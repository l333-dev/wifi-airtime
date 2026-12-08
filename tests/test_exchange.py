"""group_exchange、exchange_table（フレーム交換ごとのエアタイム）のテスト"""

import pandas as pd

import ana

AP = "00:00:00:00:00:0a"
STA = "00:00:00:00:00:0b"
BCAST = "ff:ff:ff:ff:ff:ff"


def row(time, type_, subtype, src, dst, airtime, tx=None, tx_inferred=False, ampdu_id=None, ampdu_pos=None,
        resp=None, cast="unicast", retry=False, capture_rate=None, device="dev", rate=1.0, mcs=None):
  return {"file": "x.pcapng", "time": time, "type": type_, "subtype": subtype, "src": src, "dst": dst,
          "tx": tx if tx is not None else src, "tx_inferred": tx_inferred, "device": device,
          "cast": cast, "rx_cast": cast, "proto": "p", "rate": rate, "mcs": mcs, "ch_match": "same",
          "retry_or_retx": retry, "airtime_ampdu": airtime, "airtime_resp_est": resp, "freq": 2412,
          "ampdu_id": ampdu_id, "ampdu_pos": ampdu_pos, "capture_rate": capture_rate}


def run(rows):
  df = pd.DataFrame(rows)
  df["ampdu_id"] = df["ampdu_id"].astype("Int64")
  df["ampdu_pos"] = df["ampdu_pos"].astype("Int64")
  df = ana.group_exchange(df)
  return df, ana.exchange_table(df)


def test_grouping_and_table():
  rows = [
    # 1: RTS → CTS → A-MPDU（2サブフレーム）。Block Ack は記録されず、推定 38µs
    row(0.0000, 1, 11, STA, AP, 52.0, device="Pi1", rate=24.0),
    row(0.0001, 1, 12, None, STA, 44.0, tx=AP, tx_inferred=True, device="AP_Pi3", rate=24.0),
    row(0.0002, 2, 8, STA, AP, 300.0, ampdu_id=1, ampdu_pos=1, capture_rate=0.8, device="Pi1", rate=None, mcs=4),
    row(0.0002, 2, 8, STA, AP, 200.0, ampdu_id=1, ampdu_pos=2, resp=38.0, retry=True, device="Pi1", rate=None, mcs=4),
    # 2: データ → ACK（記録された）
    row(0.0100, 2, 8, AP, STA, 100.0, resp=0.0, device="AP_Pi3"),
    row(0.0101, 1, 13, None, AP, 30.0, tx=STA, tx_inferred=True, device="Pi1"),
    # 3: ブロードキャスト（応答なし）
    row(0.0200, 0, 8, AP, BCAST, 1500.0, cast="broadcast", device="AP_Pi3"),
    # 4: RTS を取りこぼした CTS（tx=None, no_src）→ データ（ACK は記録されず、推定 34µs）
    row(0.0300, 1, 12, None, AP, 44.0, tx=None, device="no_src"),
    row(0.0301, 2, 8, AP, STA, 100.0, resp=34.0, device="AP_Pi3"),
  ]
  df, t = run(rows)
  assert list(df["xchg_id"]) == [1, 1, 1, 1, 2, 2, 3, 4, 4]

  x1 = t.iloc[0]
  assert x1["pattern"] == "RTS-CTS-AMPDU"
  assert x1["kind"] == "QoSData" and x1["tx"] == STA and x1["device"] == "Pi1"
  assert pd.isna(x1["rate"]) and x1["mcs"] == 4  # HT の空欄 rate に RTS の rate(24.0) が混ざらない
  assert x1["frames"] == 4 and x1["ppdus"] == 3
  assert x1["airtime_us"] == 52 + 44 + 300 + 200
  assert x1["resp_est_us"] == 38
  assert x1["sifs_us"] == 10 * 3   # RTS-CTS、CTS-A-MPDU、A-MPDU-（推定の）Block Ack
  assert x1["total_us"] == 596 + 38 + 30
  assert bool(x1["retry_or_retx"])
  assert x1["weight"] == 1 / 0.8

  x2 = t.iloc[1]
  assert x2["pattern"] == "QoSData-ACK" and x2["sifs_us"] == 10 and x2["total_us"] == 140
  x3 = t.iloc[2]
  assert x3["pattern"] == "Beacon" and x3["sifs_us"] == 0 and x3["total_us"] == 1500
  assert x3["cast"] == "broadcast" and x3["weight"] == 1.0
  x4 = t.iloc[3]
  assert x4["pattern"] == "CTS-QoSData" and x4["kind"] == "QoSData"
  assert x4["tx"] == AP and x4["device"] == "AP_Pi3"  # 先頭の CTS(no_src) ではなく主フレームの送信元を使う
  assert x4["total_us"] == 44 + 100 + 34 + 2 * 10


def test_low_capture_rate_weight_is_one():
  # 取得率が CAPTURE_MIN_RATE 未満（low）の交換は、capture_rate を残しつつ weight は 1.0（補正しない）
  rows = [
    row(0.0, 0, 8, AP, BCAST, 1500.0, cast="broadcast", capture_rate=0.2),
    row(0.1, 1, 13, None, AP, 30.0, tx=None, device="no_src"),  # 制御フレームだけの交換は first を使う
  ]
  _, t = run(rows)
  assert t.loc[0, "capture_rate"] == 0.2
  assert t.loc[0, "weight"] == 1.0
  assert t.loc[1, "pattern"] == "ACK" and t.loc[1, "device"] == "no_src" and t.loc[1, "weight"] == 1.0


def test_gap_splits():
  # 時刻差が max_gap 以上なら、ACK でも別のフレーム交換
  rows = [row(0.0, 2, 8, AP, STA, 100.0), row(0.01, 1, 13, None, AP, 30.0, tx=STA, tx_inferred=True)]
  df, _ = run(rows)
  assert list(df["xchg_id"]) == [1, 2]
