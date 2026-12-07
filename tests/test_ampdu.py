"""group_ampdu（A-MPDU のまとまりの推定と、まとまり単位のエアタイム）のテスト

期待値は手計算した値。MCS 4（20MHz、ロングGI、1ストリーム）は 1シンボル 4µs で 156 ビット（39 Mbps）、
2.4GHz なので信号拡張 6µs、プリアンブルは 8+8+4+8+4+4 = 36µs。
"""

import math

import pandas as pd

import ana

AP = "00:00:00:00:00:0a"
STA = "00:00:00:00:00:0b"


def sub(time, mac_ts, seq, frame_len, rssi, mcs=4, src=AP, dst=STA):
  """1サブフレーム分の行。airtime 列は ana.calc_airtime で1行ずつ計算した値（従来の計算）"""
  return {"time": time, "type": 2, "subtype": 8, "src": src, "dst": dst, "seq": seq,
          "frame_len": frame_len, "rssi": rssi, "mac_ts": mac_ts, "mcs": mcs,
          "bw40": False, "short_gi": False, "freq": 2412, "rate": None,
          "airtime": ana.calc_airtime(frame_len, None, False, mcs, False, False, 2412)}


def three_subframes():
  # サブフレーム1: 4 + 1538 = 1542 → パディングして 1544 バイト。送信時間 1544×8/39 = 316.7µs
  # サブフレーム2: 同じく 1544 バイト
  # サブフレーム3（最後）: 4 + 90 = 94 バイト（最後はパディングしない）
  t0 = 1_000_000
  return [sub(0.0, t0, 100, 1538, -40),
          sub(0.0003, t0 + 317, 101, 1538, 0),
          sub(0.0006, t0 + 634, 102, 90, 0)]


def run(rows):
  return ana.group_ampdu(pd.DataFrame(rows))


def test_three_subframe_ampdu():
  out = run(three_subframes())
  assert list(out["ampdu_id"]) == [1, 1, 1]
  assert list(out["ampdu_pos"]) == [1, 2, 3]

  # 従来の計算（1行ごと）: 1538 バイトは (16+12304+6)/156 = 79.01 → 80 シンボル → 36+320+6 = 362µs
  #                       90 バイトは (16+720+6)/156 = 4.76 → 5 シンボル → 36+20+6 = 62µs
  assert list(out["airtime"]) == [362, 362, 62]
  # まとまり単位: PSDU = 1544 + 1544 + 94 = 3182 バイト
  #   (16 + 8×3182 + 6)/156 = 163.3 → 164 シンボル → 36 + 656 + 6 = 698µs
  assert math.isclose(out["airtime_ampdu"].sum(), 698)
  # 各サブフレームの長さの割合で分ける
  assert math.isclose(out.loc[0, "airtime_ampdu"], 698 * 1544 / 3182)
  assert math.isclose(out.loc[2, "airtime_ampdu"], 698 * 94 / 3182)


def test_two_subframes_short_gi_40mhz():
  # MCS 7、40MHz、ショートGI: 1シンボル 3.6µs で 540 ビット（150 Mbps）
  # サブフレーム1: 4 + 200 = 204 バイト → 送信時間 204×8/150 = 10.88µs
  # サブフレーム2（最後）: 4 + 300 = 304 バイト
  rows = [sub(0.0, 5000, 7, 200, -30, mcs=7), sub(0.0, 5011, 8, 300, 0, mcs=7)]
  for r in rows:
    r["bw40"] = True
    r["short_gi"] = True
    # 入力の airtime 列も、40MHz・ショートGI で計算し直しておく（1行ずつの計算）
    r["airtime"] = ana.calc_airtime(r["frame_len"], None, False, 7, True, True, 2412)
  out = run(rows)
  assert list(out["ampdu_pos"]) == [1, 2]
  # PSDU = 204 + 304 = 508 → (16 + 4064 + 6)/540 = 7.57 → 8 シンボル → 8×3.6 = 28.8 → 4µs 単位で 32µs
  #   36 + 32 + 6 = 74µs
  assert math.isclose(out["airtime_ampdu"].sum(), 74)


def positions(out):
  """ampdu_pos 列を、空欄を None にしたリストで返す"""
  return [None if pd.isna(p) else int(p) for p in out["ampdu_pos"]]


def changed(**edits):
  """three_subframes() の2個目と3個目の行を書き換えたもの"""
  rows = [dict(x) for x in three_subframes()]
  for r in rows[1:]:
    for k, v in edits.items():
      r[k] = v(r[k]) if callable(v) else v
  return rows


def test_not_grouped():
  # 2個目以降の rssi が記録されている → それぞれ別の送信（まとめない）
  out = run(changed(rssi=-40))
  assert positions(out) == [None, None, None]
  # TSFT のずれが許容幅（16µs）を超える → 1個目とはまとめない（2個目と3個目はまとまる）
  out = run(changed(mac_ts=lambda t: t + 40))
  assert positions(out) == [None, 1, 2]
  # 宛先が違う → 1個目とはまとめない
  out = run(changed(dst="00:00:00:00:00:0c"))
  assert positions(out) == [None, 1, 2]
  # MCS が違う → まとめない
  out = run(changed(mcs=5))
  assert positions(out)[0] is None
  # まとまっていない行の airtime_ampdu は airtime と同じ
  assert out.loc[0, "airtime_ampdu"] == out.loc[0, "airtime"]


def test_seq_gap_within_window():
  # Block Ack の再送でシーケンス番号が飛んでも（100 → 103）、TSFT が合えば同じ A-MPDU
  rows = three_subframes()
  rows[1]["seq"] = 103
  rows[2]["seq"] = 104
  assert positions(run(rows)) == [1, 2, 3]
  # 64 以上離れていたら別
  rows[1]["seq"] = 100 + 64
  rows[2]["seq"] = 100 + 65
  assert positions(run(rows)) == [None, 1, 2]


def test_non_ht_untouched():
  # HT でないフレーム（mcs が空欄）は、そのまま
  rows = [{"time": 0.0, "type": 0, "subtype": 8, "src": AP, "dst": "ff:ff:ff:ff:ff:ff", "seq": 1,
           "frame_len": 200, "rssi": 0, "mac_ts": 1, "mcs": None, "bw40": False, "short_gi": False,
           "freq": 2412, "rate": 1.0, "airtime": 1792}] * 2
  out = run(rows)
  assert out["ampdu_id"].isna().all()
  assert list(out["airtime_ampdu"]) == [1792, 1792]


def test_head_subframe_lost():
  # 先頭のサブフレーム（rssi が記録される行）を取りこぼすと、rssi = 0 の行から新しいまとまりが始まる
  rows = three_subframes()[1:]
  out = run(rows)
  assert positions(out) == [1, 2]
  assert list(out["rssi"]) == [0, 0]
  # 残った rssi = 0 の行が1行だけなら、まとまりにならない
  out = run(three_subframes()[2:])
  assert positions(out) == [None]
  assert out.loc[0, "airtime_ampdu"] == out.loc[0, "airtime"]


def test_tsft_wrap_splits():
  # TSFT が 32 ビットで一周すると差が大きく外れるので、そこでまとまりが切れる
  rows = three_subframes()
  base = 2**32 - 400
  for r, t in zip(rows, [base, base + 317, 234]):  # 3個目で一周（base + 634 - 2^32 = 234）
    r["mac_ts"] = t
  assert positions(run(rows)) == [1, 2, None]
