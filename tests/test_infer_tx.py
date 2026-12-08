"""infer_tx（ACK/CTS の送信元の推定）のテスト

フレームの表を手で作り、tx 列と tx_inferred 列が規則どおりに決まるかを確かめる。
"""

import pandas as pd

import ana

A = "00:00:00:00:00:0a"
B = "00:00:00:00:00:0b"
C = "00:00:00:00:00:0c"
D = "00:00:00:00:00:0d"
BCAST = "ff:ff:ff:ff:ff:ff"

DEVICES = {A: "Pi1", B: "AP_Pi3"}


def frame(time, type_, subtype, src, dst):
  """infer_tx が使う列だけを持つ、1フレーム分の辞書を作る"""
  return {"time": time, "type": type_, "subtype": subtype, "src": src, "dst": dst}


def data(time, src, dst):
  return frame(time, 2, 8, src, dst)  # QoS Data


def rts(time, src, dst):
  return frame(time, 1, ana.SUBTYPE_RTS, src, dst)


def cts(time, dst):
  return frame(time, 1, ana.SUBTYPE_CTS, None, dst)  # CTS には送信元アドレスが無い


def ack(time, dst):
  return frame(time, 1, ana.SUBTYPE_ACK, None, dst)  # ACK には送信元アドレスが無い


def run(*frames, max_gap=ana.DEFAULT_RESP_GAP):
  return ana.infer_tx(pd.DataFrame(list(frames)), max_gap)


def test_data_then_ack():
  # データ(A→B) の直後の ACK(宛先A) は、データの受信者 B が送った
  out = run(data(0.0, A, B), ack(0.0001, A))
  assert out.loc[1, "tx"] == B
  assert bool(out.loc[1, "tx_inferred"])
  # データの行は src のまま、推定ではない
  assert out.loc[0, "tx"] == A
  assert not bool(out.loc[0, "tx_inferred"])


def test_rts_then_cts():
  # RTS(A→B) の直後の CTS(宛先A) は、RTS の受信者 B が送った
  out = run(rts(0.0, A, B), cts(0.00005, A))
  assert out.loc[1, "tx"] == B
  assert bool(out.loc[1, "tx_inferred"])


def test_cts_without_rts_not_inferred():
  # 直前に一致する RTS が無い CTS は、CTS-to-self か RTS 取りこぼしか区別できないため推定しない
  out = run(data(0.0, C, D), cts(0.00005, A))
  assert pd.isna(out.loc[1, "tx"])
  assert not bool(out.loc[1, "tx_inferred"])
  assert ana.device_name(out.loc[1, "tx"], DEVICES) == "no_src"
  # 直前がデータで src が一致しても、RTS でなければ推定しない
  out = run(data(0.0, A, B), cts(0.00005, A))
  assert pd.isna(out.loc[1, "tx"])
  assert not bool(out.loc[1, "tx_inferred"])
  # 先頭の CTS（直前のフレームが無い）も推定しない
  out = run(cts(0.0, A))
  assert pd.isna(out.loc[0, "tx"])
  assert not bool(out.loc[0, "tx_inferred"])


def test_ack_after_unrelated_frame():
  # 直前が無関係なフレーム(C→D)の ACK(宛先A) は、送信元が分からない
  out = run(data(0.0, C, D), ack(0.0001, A))
  assert pd.isna(out.loc[1, "tx"])
  assert not bool(out.loc[1, "tx_inferred"])
  assert ana.device_name(out.loc[1, "tx"], DEVICES) == "no_src"
  # 先頭の ACK（直前のフレームが無い）も分からない
  out = run(ack(0.0, A))
  assert pd.isna(out.loc[0, "tx"])
  assert ana.device_name(out.loc[0, "tx"], DEVICES) == "no_src"


def test_ack_after_broadcast():
  # ブロードキャストには ACK が返らないので、直前のブロードキャストから推定しない
  out = run(data(0.0, A, BCAST), ack(0.0001, A))
  assert pd.isna(out.loc[1, "tx"])


def test_gap_too_large():
  # 時刻差が max_gap 以上なら推定しない（ちょうど max_gap も含む）
  gap = 0.001
  out = run(data(0.0, A, B), ack(gap, A), max_gap=gap)
  assert pd.isna(out.loc[1, "tx"])
  assert not bool(out.loc[1, "tx_inferred"])
  out = run(data(0.0, A, B), ack(0.005, A))  # 既定の 0.002 秒を超える
  assert pd.isna(out.loc[1, "tx"])
  # 少しでも短ければ推定する
  out = run(data(0.0, A, B), ack(gap * 0.9, A), max_gap=gap)
  assert out.loc[1, "tx"] == B


def test_sorted_by_time():
  # 時刻順でない表でも、並べ直してから推定する
  out = run(ack(0.0001, A), data(0.0, A, B))
  assert list(out["time"]) == [0.0, 0.0001]
  assert out.loc[1, "tx"] == B


def test_columns_after_src():
  # tx と tx_inferred は src のすぐ後ろに入り、src は変えない
  out = run(data(0.0, A, B), ack(0.0001, A))
  cols = list(out.columns)
  assert cols[cols.index("src") + 1: cols.index("src") + 3] == ["tx", "tx_inferred"]
  assert pd.isna(out.loc[1, "src"])
