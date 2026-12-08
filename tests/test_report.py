"""experiments/2026-11_bcast/report.py のテスト（ana.py の CSV の読み方と、表2の再送の列）"""

import importlib.util
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("report", ROOT / "experiments" / "2026-11_bcast" / "report.py")
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


def test_null_proto_is_kept(tmp_path):
  # proto 列の "null"（Null Data）は欠損値にせず、文字列のまま読む。空欄は欠損値
  path = tmp_path / "x.csv"
  pd.DataFrame({"proto": ["null", "ARP", None], "rate": [1.0, None, 6.0]}).to_csv(path, index=False)
  df = pd.read_csv(path, **report.READ_CSV)
  assert list(df["proto"][:2]) == ["null", "ARP"]
  assert pd.isna(df["proto"][2])
  assert pd.isna(df["rate"][1])


def test_retry_or_retx(tmp_path):
  # 表2: retry は Retry ビットだけ、retry_or_retx は Retry ビットか retx
  ap = report.AP_NAME
  frames = pd.DataFrame({
    "time": [0.0, 1.0, 2.0, 10.0],
    "type": [2, 2, 2, 2], "subtype": [8, 8, 8, 8],
    "cast": ["unicast"] * 4,
    "device": [ap, ap, "Pi1", "external"],
    report.AIR: [100.0, 200.0, 300.0, 400.0],
    report.CORR: [125.0, 250.0, 300.0, 400.0],
    report.CORR_TX: [130.0, 260.0, 310.0, 400.0],
    "retry": [False, False, True, False],
    "retx": [False, True, False, True],
    "ch_match": ["same"] * 4,
  })
  t = report.own_breakdown(frames, tmp_path / "f.csv")
  per = lambda us: us / 1e6 / 10 * 100
  assert abs(t["retry"] - per(300)) < 1e-12               # Pi1 の Retry ビットだけ
  assert abs(t["retry_or_retx"] - per(500)) < 1e-12       # AP の retx（200）も入る。外部は入らない
  assert abs(t["retry_or_retx_corr"] - per(550)) < 1e-12  # 補正した値（250 + 300）
  assert abs(t["external_ref"] - per(400)) < 1e-12


def test_own_occupancy_splits_channels(tmp_path):
  # 表1: 自分の機器の同じチャネルの分（補正前・補正後）と、別チャネル・不明の分を分ける。外部は入らない
  frames = pd.DataFrame({
    "time": [0.0, 1.0, 2.0, 3.0, 10.0],
    "device": ["Pi1", "Pi1", "Pi1", "AP_Pi3", "external"],
    report.AIR: [100.0, 200.0, 300.0, 400.0, 1000.0],
    report.CORR: [125.0, 200.0, 300.0, 400.0, 1000.0],
    report.CORR_TX: [130.0, 200.0, 300.0, 410.0, 1000.0],
    "ch_match": ["same", "other", "unknown", "same", "same"],
  })
  t = report.own_occupancy(frames, tmp_path / "f.csv")
  per = lambda us: us / 1e6 / 10 * 100
  assert abs(t["own_captured"] - per(500)) < 1e-12
  assert abs(t["own_corrected"] - per(525)) < 1e-12
  assert abs(t["own_other_ch"] - per(200)) < 1e-12
  assert abs(t["own_unknown_ch"] - per(300)) < 1e-12


def test_own_exchanges():
  # 表8: 主なチャネル・同じチャネル・自分の機器のフレーム交換だけを、並びごとにまとめる
  x = pd.DataFrame({
    "file": ["loop_ch1_26_11_2026.pcapng"] * 3 + ["loop_ch2_26_11_2026.pcapng"],
    "xchg_id": [1, 2, 3, 1],
    "device": ["Pi1", "Pi1", "external", "Pi1"],
    "cast": ["multicast"] * 4,
    "pattern": ["RTS-CTS-QoSData"] * 4,
    "ch_match": ["same"] * 4,
    "total_us": [200.0, 100.0, 999.0, 999.0],
    "airtime_us": [140.0, 60.0, 999.0, 999.0],
    "resp_est_us": [30.0, 30.0, 0.0, 0.0],
    "sifs_us": [30.0, 10.0, 0.0, 0.0],
    "retry_or_retx": [True, False, False, False],
    "weight": [1.25, 1.0, 1.0, 1.0],
  })
  t = report.own_exchanges(x, {"loop_ch1_26_11_2026.pcapng": 10.0})
  assert len(t) == 1
  r = t.iloc[0]
  assert r["exchanges"] == 2 and r["exchanges_corr"] == 2.25
  assert r["total_us_mean"] == 150.0 and r["retry_pct"] == 50.0
  assert abs(r["occupancy_corr_pct"] - (200 * 1.25 + 100) / 1e6 / 10 * 100) < 1e-12


def test_response_upper(tmp_path):
  # 表7（補足）: airtime_resp_est を送信元で分ける。自分の機器は Block Ack と ACK に分ける
  ap = report.AP_NAME
  frames = pd.DataFrame({
    "time": [0.0, 1.0, 2.0, 3.0, 10.0],
    "device": [ap, ap, "Pi1", "external", "external"],
    "ampdu_id": [1, None, None, None, None],
    "airtime_resp_est": [38.0, 34.0, 0.0, 304.0, None],
  })
  t = report.response_upper(frames, tmp_path / "f.csv")
  per = lambda us: us / 1e6 / 10 * 100
  assert abs(t["own_block_ack_upper"] - per(38)) < 1e-12
  assert abs(t["own_ack_upper"] - per(34)) < 1e-12
  assert abs(t["own_total_upper"] - per(72)) < 1e-12
  assert abs(t["external_upper"] - per(304)) < 1e-12


def test_corrected_tx_columns(tmp_path):
  # 表1・表2: 1回の送信ごとの取得率で補正した値（_tx）も出す
  frames = pd.DataFrame({
    "time": [0.0, 10.0],
    "type": [2, 2], "subtype": [8, 8], "cast": ["unicast"] * 2,
    "device": ["Pi1", "AP_Pi3"],
    report.AIR: [100.0, 200.0], report.CORR: [110.0, 220.0], report.CORR_TX: [120.0, 240.0],
    "retry": [False, False], "retx": [False, True], "ch_match": ["same"] * 2,
  })
  per = lambda us: us / 1e6 / 10 * 100
  assert abs(report.own_occupancy(frames, tmp_path / "f.csv")["own_corrected_tx"] - per(360)) < 1e-12
  t = report.own_breakdown(frames, tmp_path / "f.csv")
  assert abs(t["own_total_corr_tx"] - per(360)) < 1e-12
  assert abs(t["retry_or_retx_corr_tx"] - per(240)) < 1e-12
