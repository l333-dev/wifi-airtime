"""estimate_response（記録されていない応答フレームのエアタイム）のテスト

期待値は手計算した値（2.4GHz、OFDM は 20µs + 4µs×シンボル数 + 信号拡張 6µs）。
  Block Ack（32 バイト）を 24Mbps: (16 + 256 + 6)/96 = 2.9 → 3 シンボル → 20 + 12 + 6 = 38µs
  ACK（14 バイト）を 24Mbps:      (16 + 112 + 6)/96 = 1.4 → 2 シンボル → 20 + 8 + 6 = 34µs
  ACK（14 バイト）を 36Mbps:      134/144 = 0.93 → 1 シンボル → 20 + 4 + 6 = 30µs
  ACK（14 バイト）を 1Mbps（ロングプリアンブル）: 192 + 112 = 304µs
"""

import math

import pandas as pd

import ana

AP = "00:00:00:00:00:0a"
STA = "00:00:00:00:00:0b"
BCAST = "ff:ff:ff:ff:ff:ff"


def row(time, type_, subtype, src, dst, mcs=None, rate=None, ampdu_id=None, ampdu_pos=None,
        tx=None, tx_inferred=False):
  return {"time": time, "type": type_, "subtype": subtype, "src": src, "dst": dst,
          "tx": tx if tx is not None else src, "tx_inferred": tx_inferred,
          "mcs": mcs, "bw40": False, "short_gi": False, "rate": rate, "short_preamble": False,
          "freq": 2412, "ampdu_id": ampdu_id, "ampdu_pos": ampdu_pos}


def ack(time, dst, by, rate):
  return row(time, 1, ana.SUBTYPE_ACK, None, dst, rate=rate, tx=by, tx_inferred=True)


def run(rows):
  df = pd.DataFrame(rows)
  df["ampdu_id"] = df["ampdu_id"].astype("Int64")
  df["ampdu_pos"] = df["ampdu_pos"].astype("Int64")
  return ana.estimate_response(df)


def test_ampdu_gets_block_ack_on_last_subframe():
  # MCS 4（39Mbps）の A-MPDU。記録が無いので必須レートの 24Mbps で Block Ack を推定する
  out = run([row(0.0, 2, 8, AP, STA, mcs=4, ampdu_id=1, ampdu_pos=1),
             row(0.0003, 2, 8, AP, STA, mcs=4, ampdu_id=1, ampdu_pos=2)])
  assert pd.isna(out.loc[0, "airtime_resp_est"])
  assert out.loc[1, "airtime_resp_est"] == 38


def test_single_data_ack():
  # まとめずに送ったユニキャストのデータ。直後に ACK が記録されていれば 0、無ければ ACK 1回分
  out = run([row(0.0, 2, 8, AP, STA, mcs=7), ack(0.0001, AP, STA, 24.0),
             row(0.01, 2, 8, AP, STA, mcs=7)])
  assert out.loc[0, "airtime_resp_est"] == 0
  assert pd.isna(out.loc[1, "airtime_resp_est"])  # ACK 自身は対象外
  assert out.loc[2, "airtime_resp_est"] == 34


def test_rate_from_recorded_responses():
  # STA が 39Mbps（MCS 4）のデータに 36Mbps で応えた記録があれば、必須レート（24）ではなく 36 を使う
  out = run([row(0.0, 2, 8, AP, STA, mcs=4), ack(0.0001, AP, STA, 36.0),
             row(0.01, 2, 8, AP, STA, mcs=4)])
  assert out.loc[2, "airtime_resp_est"] == 30
  # 別の速度（MCS 7）には記録が無いので、必須レートの 24Mbps
  out = run([row(0.0, 2, 8, AP, STA, mcs=4), ack(0.0001, AP, STA, 36.0),
             row(0.01, 2, 8, AP, STA, mcs=7)])
  assert out.loc[2, "airtime_resp_est"] == 34


def test_cck_and_not_applicable():
  # 1Mbps（CCK）のデータには 1Mbps の ACK
  out = run([row(0.0, 2, 8, AP, STA, rate=1.0)])
  assert out.loc[0, "airtime_resp_est"] == 304
  # ブロードキャストのデータ、管理フレームは対象外（空欄）
  out = run([row(0.0, 2, 8, AP, BCAST, rate=1.0), row(0.1, 0, 13, AP, STA, rate=1.0)])
  assert out["airtime_resp_est"].isna().all()


def test_fallback_rate():
  assert ana.fallback_response_rate(39.0) == (24.0, False)
  assert ana.fallback_response_rate(19.5) == (12.0, False)
  assert ana.fallback_response_rate(6.5) == (6.0, False)
  assert ana.fallback_response_rate(5.5) == (5.5, False)
  assert math.isclose(ana.phy_rate(7, True, True, None), 150.0)


def test_recorded_block_ack():
  # A-MPDU の直後に Block Ack が記録されていれば 0
  ba = row(0.0004, 1, ana.SUBTYPE_BA, STA, AP, rate=24.0)
  out = run([row(0.0, 2, 8, AP, STA, mcs=4, ampdu_id=1, ampdu_pos=1),
             row(0.0003, 2, 8, AP, STA, mcs=4, ampdu_id=1, ampdu_pos=2), ba])
  assert out.loc[1, "airtime_resp_est"] == 0


def test_max_gap():
  # 応答とみなす時刻差（max_gap）を短くすると、遅れて記録された ACK は応答とみなさない
  rows = [row(0.0, 2, 8, AP, STA, mcs=7), ack(0.0015, AP, STA, 24.0)]
  assert run(rows).loc[0, "airtime_resp_est"] == 0
  df = pd.DataFrame(rows)
  df["ampdu_id"] = df["ampdu_id"].astype("Int64")
  df["ampdu_pos"] = df["ampdu_pos"].astype("Int64")
  assert ana.estimate_response(df, max_gap=0.001).loc[0, "airtime_resp_est"] == 34
