"""summarize（切り口ごとの集計）のテスト"""

import math

import pandas as pd

import ana


def frames():
  """HT（rate が空欄）と OFDM（mcs が空欄）が混ざった、10秒間の表"""
  return pd.DataFrame({
    "file": ["x.pcapng"] * 4,
    "time": [0.0, 2.0, 5.0, 10.0],
    "rate": [6.0, None, 24.0, None],
    "mcs": [None, 7, None, 3],
    "airtime": [100.0, 200.0, 300.0, 400.0],
    "airtime_ampdu": [100.0, 150.0, 300.0, 350.0],
    "airtime_corr": [125.0, 150.0, 300.0, 350.0],
    "airtime_corr_tx": [130.0, 150.0, 300.0, 350.0],
    "rssi": [-40, 0, -60, -50],
  })


def test_blank_key_is_kept():
  # 空欄のある列で集計しても、空欄の行が消えず、占有率の合計が全体と一致する
  df = frames()
  total = df["airtime"].sum() / 1e6 / 10.0
  for key in ["rate", "mcs"]:
    table = ana.summarize(df, key)
    assert table["frames"].sum() == len(df)
    assert math.isclose(table["occupancy"].sum(), total)
  # 空欄の分類も1行として出る
  table = ana.summarize(df, "rate")
  blank = table[table["rate"].isna()]
  assert len(blank) == 1
  assert blank["airtime_us"].iloc[0] == 600.0


def test_ampdu_occupancy():
  # airtime_ampdu 列の合計から、別の占有率の列を出す。既存の occupancy は変わらない
  table = ana.summarize(frames().assign(all="x"), "all")
  assert math.isclose(table["occupancy"].iloc[0], 1000e-6 / 10)
  assert math.isclose(table["occupancy_ampdu"].iloc[0], 900e-6 / 10)
  # 取りこぼしを補正した airtime_corr 列からも占有率を出す
  assert math.isclose(table["occupancy_corr"].iloc[0], 925e-6 / 10)


def test_rssi_excludes_zero():
  # rssi が 0 の行（記録されていない）は、平均・中央値から除く
  table = ana.summarize(frames().assign(all="x"), "all")
  assert math.isclose(table["rssi_mean"].iloc[0], -50)    # (-40 - 60 - 50) / 3
  assert math.isclose(table["rssi_median"].iloc[0], -50)
  # 分類の中が 0 だけなら空欄
  table = ana.summarize(frames(), "mcs")
  assert pd.isna(table.loc[table["mcs"] == 7, "rssi_mean"].iloc[0])


def test_old_columns_first():
  # 以前からある列の並びは変えず、新しい列は後ろに足す
  cols = list(ana.summarize(frames(), "rate").columns)
  assert cols[:8] == ["file", "duration_s", "rate", "frames", "missing", "airtime_us", "airtime_s", "occupancy"]


def test_corr_tx_occupancy():
  # 1回の送信ごとの取得率で補正した airtime_corr_tx 列からも占有率を出す
  table = ana.summarize(frames().assign(all="x"), "all")
  assert math.isclose(table["occupancy_corr_tx"].iloc[0], 930e-6 / 10)
