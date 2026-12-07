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
    "retry": [False, False, True, False],
    "retx": [False, True, False, True],
  })
  t = report.own_breakdown(frames, tmp_path / "f.csv")
  assert abs(t["retry"] - 300e-6 / 10 * 100) < 1e-12          # Pi1 の Retry ビットだけ
  assert abs(t["retry_or_retx"] - 500e-6 / 10 * 100) < 1e-12  # AP の retx（200）も入る。外部は入らない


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
