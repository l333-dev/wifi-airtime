"""flow_capture、estimate_capture（取りこぼしの補正）のテスト"""

import math

import pandas as pd

import ana

AP = "00:00:00:00:00:0a"
STA = "00:00:00:00:00:0b"
BCAST = "ff:ff:ff:ff:ff:ff"


def test_flow_capture_counts_gaps():
  # 0〜9 のうち 3 と 7 を取りこぼした。8 は2回（再送）記録された → 8/10
  seq = pd.Series([0, 1, 2, 4, 5, 6, 8, 8, 9])
  assert ana.flow_capture(seq) == (8, 10)


def test_flow_capture_wrap_and_break():
  # 4095 → 0 は一周（取りこぼしではない）。100 以上の飛びは切れ目（再接続など）とみなし、取りこぼしに数えない
  seq = pd.Series([4094, 4095, 0, 1, 500, 501, 503])
  captured, expected = ana.flow_capture(seq)
  assert (captured, expected) == (7, 4 + 4)


def frames(qos_seq, beacon_seq):
  rows = []
  t = 0.0
  for s in beacon_seq:
    rows.append({"time": t, "type": 0, "subtype": 8, "src": AP, "dst": BCAST, "tid": None, "seq": s,
                 "bss": AP, "ch_match": "same", "airtime_ampdu": 1000.0})
    t += 0.1
  for s in qos_seq:
    rows.append({"time": t, "type": 2, "subtype": 8, "src": AP, "dst": STA, "tid": 0, "seq": s,
                 "bss": AP, "ch_match": "same", "airtime_ampdu": 100.0})
    t += 0.001
  # 非 QoS の管理フレーム（Probe Response）→ Beacon の取得率で補正
  rows.append({"time": t, "type": 0, "subtype": 5, "src": AP, "dst": STA, "tid": None, "seq": 9,
               "bss": AP, "ch_match": "same", "airtime_ampdu": 500.0})
  # ACK（制御フレーム）→ 補正しない
  rows.append({"time": t + 0.0001, "type": 1, "subtype": 13, "src": None, "dst": AP, "tid": None, "seq": None,
               "bss": AP, "ch_match": "same", "airtime_ampdu": 30.0})
  # 別チャネルの Beacon → 補正しない
  rows.append({"time": t + 0.01, "type": 0, "subtype": 8, "src": "00:00:00:00:00:66", "dst": BCAST, "tid": None,
               "seq": 1, "bss": "00:00:00:00:00:66", "ch_match": "other", "airtime_ampdu": 1000.0})
  return pd.DataFrame(rows)


def test_estimate_capture():
  # Beacon: 0〜39 のうち 1, 5, 9, …（10件）を取りこぼし → 30/40 = 0.75
  beacon_seq = [s for s in range(40) if s % 4 != 1]
  # QoS: 0〜49 のうち 1, 6, 11, …（10件）を取りこぼし → 40/50 = 0.8
  qos_seq = [s for s in range(50) if s % 5 != 1]
  out = ana.estimate_capture(frames(qos_seq, beacon_seq))
  b = out[(out["type"] == 0) & (out["subtype"] == 8) & (out["ch_match"] == "same")]
  q = out[out["type"] == 2]
  assert math.isclose(b["capture_rate"].iloc[0], 0.75)
  assert (b["capture_src"] == "flow").all()
  assert math.isclose(q["capture_rate"].iloc[0], 0.8)
  assert math.isclose(q["airtime_corr"].iloc[0], 100.0 / 0.8)
  probe = out[(out["type"] == 0) & (out["subtype"] == 5)].iloc[0]
  assert probe["capture_src"] == "beacon" and math.isclose(probe["airtime_corr"], 500.0 / 0.75)
  ack = out[out["type"] == 1].iloc[0]
  assert ack["capture_src"] == "none" and ack["airtime_corr"] == 30.0
  other = out[out["ch_match"] == "other"].iloc[0]
  assert other["capture_src"] == "none" and other["airtime_corr"] == 1000.0


def test_low_rate_is_not_corrected():
  # 取得率が CAPTURE_MIN_RATE 未満（遠くの送信元）なら補正しない。取得率の値は残す
  beacon_seq = list(range(0, 40, 4))  # 37 件中 10 件 → 0.27
  out = ana.estimate_capture(frames([s for s in range(50) if s % 5 != 1], beacon_seq))
  b = out[(out["type"] == 0) & (out["subtype"] == 8) & (out["ch_match"] == "same")]
  assert (b["capture_src"] == "low").all()
  assert math.isclose(b["capture_rate"].iloc[0], 10 / 37)
  assert (b["airtime_corr"] == b["airtime_ampdu"]).all()
  probe = out[(out["type"] == 0) & (out["subtype"] == 5)].iloc[0]
  assert probe["capture_src"] == "low" and probe["airtime_corr"] == 500.0
  # QoS の流れ（0.8）は補正する
  q = out[out["type"] == 2]
  assert math.isclose(q["airtime_corr"].iloc[0], 100.0 / 0.8)


def test_short_flow_falls_back_to_beacon():
  # 送られたはずの数が CAPTURE_MIN_EXPECTED 未満の QoS の流れは、Beacon の取得率で代える
  beacon_seq = [s for s in range(40) if s % 4 != 1]
  out = ana.estimate_capture(frames([0, 2, 4], beacon_seq))
  q = out[out["type"] == 2]
  assert (q["capture_src"] == "beacon").all()
  assert math.isclose(q["capture_rate"].iloc[0], 0.75)


def test_transmission_capture():
  # 再送が記録されていなければ、番号単位の取得率と同じ
  assert math.isclose(ana.transmission_capture(80, 100, 80), 0.8)
  # 番号ごとに2回ずつ送り、1回ごとに 0.7 で記録 → r = 1 - 0.3^2 = 0.91、c = 2 × 0.7 = 1.4
  p = ana.transmission_capture(91, 100, 140)
  assert abs(p - 0.7) < 1e-6
  assert p < 0.91
  # モデルに合わない（再送が一部の番号に偏っている）時は、番号単位の取得率を返す
  assert math.isclose(ana.transmission_capture(50, 100, 100), 0.5)


def test_estimate_capture_tx_columns():
  # QoS の流れで再送が記録されていれば、capture_rate_tx は capture_rate より小さく、airtime_corr_tx は大きい
  beacon_seq = [s for s in range(40) if s % 4 != 1]
  qos_seq = [s for s in range(50) if s % 5 != 1]
  qos_seq = sorted(qos_seq + qos_seq[:20])  # 20 個の番号を2回ずつ記録（再送）
  out = ana.estimate_capture(frames(qos_seq, beacon_seq))
  q = out[out["type"] == 2]
  assert math.isclose(q["capture_rate"].iloc[0], 0.8)
  assert q["capture_rate_tx"].iloc[0] < 0.8
  assert (q["airtime_corr_tx"] > q["airtime_corr"]).all()
  # Beacon（再送なし）と、Beacon の取得率で代えた行は同じ
  b = out[(out["type"] == 0) & (out["ch_match"] == "same")]
  assert (b["capture_rate_tx"] == b["capture_rate"]).all()
  assert (b["airtime_corr_tx"] == b["airtime_corr"]).all()
