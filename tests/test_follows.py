"""follows_closely（応答として続いたかの判定。TSFT を使い、使えない時は受信時刻）と、それを使う処理のテスト"""

import pandas as pd

import ana

AP = "00:00:00:00:00:0a"
STA = "00:00:00:00:00:0b"


def test_tsft_or_host_time():
  # 2行目: 受信時刻の差は 5ms（2ms を超える）でも、TSFT では「前の送信の終わり +10µs」→ 続いた
  # 3行目: 受信時刻の差は 0.1ms（2ms 未満）→ TSFT で離れていても、以前からの判定どおり続いた
  # 4行目: 受信時刻の差 10ms、TSFT でも前の送信の終わりから 2000µs → 続いていない
  df = pd.DataFrame({
    "time": [0.0, 0.005, 0.0051, 0.0151],
    "mac_ts": [1000.0, 1310.0, 1310.0 + 30 + 2000, 3340.0 + 100 + 2000],
    "airtime": [300.0, 30.0, 100.0, 50.0],
  })
  assert list(ana.follows_closely(df)) == [False, True, True, False]


def test_series_switch_falls_back_to_host_time():
  # TSFT の系列が入れ替わった所（TSFT の差が受信時刻の差と 1 秒以上ずれる）は、受信時刻で判定する
  df = pd.DataFrame({
    "time": [0.0, 0.0005, 0.0100],
    "mac_ts": [1000.0, 5e9, 5e9 + 9500.0],
    "airtime": [300.0, 30.0, 100.0],
  })
  # 2行目: 系列が入れ替わった → 受信時刻の差 0.5ms < 2ms → True
  # 3行目: 同じ系列で、前の送信の終わりから 9470µs → False
  assert list(ana.follows_closely(df)) == [False, True, False]


def test_no_mac_ts_uses_host_time():
  df = pd.DataFrame({"time": [0.0, 0.001, 0.01], "airtime": [100.0, 30.0, 30.0]})
  assert list(ana.follows_closely(df)) == [False, True, False]


def test_infer_tx_with_tsft():
  # 受信時刻の差は 3ms（以前の 2ms 判定では推定できなかった）が、TSFT ではデータの直後の ACK
  df = pd.DataFrame({
    "time": [0.0, 0.003], "type": [2, 1], "subtype": [8, ana.SUBTYPE_ACK],
    "src": [AP, None], "dst": [STA, AP],
    "mac_ts": [0.0, 300.0 + 3], "airtime": [300.0, 30.0],
  })
  out = ana.infer_tx(df)
  assert out.loc[1, "tx"] == STA and bool(out.loc[1, "tx_inferred"])


def test_exchange_ampdu_ignores_host_time_and_cts_uses_tsft():
  # RTS → CTS → A-MPDU（2サブフレーム）。受信時刻はばらばら（CTS→A-MPDU 4ms、サブフレーム間 10ms）でも、
  # TSFT で続いていれば1つのフレーム交換
  df = pd.DataFrame({
    "time": [0.0, 0.0001, 0.0041, 0.0141],
    "type": [1, 1, 2, 2], "subtype": [11, 12, 8, 8],
    "src": [STA, None, STA, STA], "dst": [AP, STA, AP, AP],
    "tx_inferred": [False, True, False, False],
    "mac_ts": [0.0, 52 + 10, 52 + 10 + 44 + 40, 52 + 10 + 44 + 40 + 2000],
    "airtime": [52.0, 44.0, 2000.0, 2000.0], "airtime_ampdu": [52.0, 44.0, 2000.0, 2000.0],
    "ampdu_id": pd.array([None, None, 1, 1], dtype="Int64"),
  })
  out = ana.group_exchange(df)
  assert list(out["xchg_id"]) == [1, 1, 1, 1]
