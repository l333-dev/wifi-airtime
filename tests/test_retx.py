"""mark_retx（シーケンス番号から見た再送）のテスト"""

import pandas as pd

import ana

A = "00:00:00:00:00:0a"
B = "00:00:00:00:00:0b"
C = "00:00:00:00:00:0c"


def run(rows):
  """(time, src, dst, seq, retry) のリストから表を作り、mark_retx をかける"""
  df = pd.DataFrame(rows, columns=["time", "src", "dst", "seq", "retry"])
  return ana.mark_retx(df)


def test_same_seq_within_window():
  # 同じ TA・RA・番号が1秒以内にもう一度出たら、retry ビットが 0 でも再送
  out = run([(0.0, A, B, 100, False), (0.3, A, B, 100, False)])
  assert list(out["retx"]) == [False, True]
  assert list(out["retry"]) == [False, False]  # retry 列は変えない


def test_outside_window_or_other_stream():
  # 1秒を超えたら再送とみなさない（ちょうど1秒は再送）
  out = run([(0.0, A, B, 100, False), (1.0, A, B, 100, False), (2.5, A, B, 100, False)])
  assert list(out["retx"]) == [False, True, False]
  # 宛先（RA）や送信元（TA）が違えば、同じ番号でも別の流れ
  out = run([(0.0, A, B, 100, False), (0.1, A, C, 100, False), (0.2, C, B, 100, False)])
  assert not out["retx"].any()


def test_no_seq_is_false():
  # シーケンス番号の無いフレーム（ACK など）は False
  out = run([(0.0, A, B, 5, False), (0.1, None, A, None, False), (0.2, A, B, 5, True)])
  assert list(out["retx"]) == [False, False, True]


def test_wraparound():
  # 1秒以内に番号が 4096 進んで同じ番号に戻っても、それは一周しただけで再送ではない
  rows = [(i * 0.0001, A, B, i % 4096, False) for i in range(4097)]
  out = run(rows)
  assert not out["retx"].any()
  # 一周をまたぐ再送（4095 → 0 → 4095）は再送
  out = run([(0.0, A, B, 4095, False), (0.01, A, B, 0, False), (0.02, A, B, 4095, False)])
  assert list(out["retx"]) == [False, False, True]


def test_column_after_retry():
  out = run([(0.0, A, B, 1, False)])
  cols = list(out.columns)
  assert cols[cols.index("retry") + 1] == "retx"


def test_tid_separate_streams():
  # QoS の TID ごとにシーケンス番号は別に数えられるので、TID が違えば同じ番号でも再送ではない
  df = pd.DataFrame([(0.0, A, B, 100, False, 0), (0.1, A, B, 100, False, 6), (0.2, A, B, 100, False, 0)],
                    columns=["time", "src", "dst", "seq", "retry", "tid"])
  out = ana.mark_retx(df)
  assert list(out["retx"]) == [False, False, True]
  # QoS でないフレーム（tid が空欄）は、1つの流れとして比べる
  df = pd.DataFrame([(0.0, A, B, 7, False, None), (0.1, A, B, 7, False, None)],
                    columns=["time", "src", "dst", "seq", "retry", "tid"])
  assert list(ana.mark_retx(df)["retx"]) == [False, True]


def test_frag_separate_fragments():
  # 断片化されたフレームは同じ seq で frag=0, 1, ... となる。別フラグメントは再送とみなさない
  df = pd.DataFrame([
    (0.0, A, B, 100, False, 0),
    (0.01, A, B, 100, False, 1),  # 2個目のフラグメント（再送ではない）
    (0.02, A, B, 100, False, 1),  # 2個目のフラグメントの再送
    (0.03, A, B, 101, False, 0),
  ], columns=["time", "src", "dst", "seq", "retry", "frag"])
  out = ana.mark_retx(df)
  assert list(out["retx"]) == [False, False, True, False]


def test_retry_or_retx_column():
  # retry_or_retx は retry か retx のどちらかが True。retx のすぐ後ろに入る
  out = run([(0.0, A, B, 100, False), (0.3, A, B, 100, False), (0.5, A, B, 101, True), (0.6, A, B, 102, False)])
  assert list(out["retry_or_retx"]) == [False, True, True, False]
  cols = list(out.columns)
  assert cols[cols.index("retx") + 1] == "retry_or_retx"


def test_default_group_keys():
  # 既定の集計に retry と retry_or_retx の両方が入る（summary_retry.csv と summary_retry_or_retx.csv ができる）
  assert "retry" in ana.DEFAULT_GROUP_KEYS
  assert "retry_or_retx" in ana.DEFAULT_GROUP_KEYS
