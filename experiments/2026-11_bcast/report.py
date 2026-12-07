"""2026年11月のブロードキャスト実験（file / idle / loop × ch1〜4 × 2日）の集計

ana.py が出したCSV（出力フォルダ）を読んで、この実験のための表を作る。
ana.py は汎用のツールなので、この実験だけの決まり（ファイル名の付け方、自分の機器の扱い）はここに書く。

使い方（リポジトリの一番上のフォルダで実行）:
  python ana.py captures -o out --devices devices.csv     # 先に ana.py で解析しておく
  python experiments/2026-11_bcast/report.py out          # この実験の表を作る

出力: <出力フォルダ>/report/ に CSV を保存し、画面にも表示する。

エアタイムは、A-MPDU をまとまり単位で計算した airtime_ampdu 列（ana.py の group_ampdu）を使う。
表1だけ、比較のために1行ずつ計算した airtime 列（補正前）の占有率も並べる。
表7（補足）は、記録されていない応答フレームの推定（ana.py の airtime_resp_est）。
値は上限値（応答が必ず返ったと仮定）で、表1〜6 の占有率には足していない。
"""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd


# ============================================================
# この実験だけの決まり
# ============================================================

# ファイル名は「条件_チャネル_日_月_年.pcapng」（例: loop_ch1_26_11_2026.pcapng）
NAME_PARTS = ["cond", "ch", "day"]

# 自分の機器ではない device の値（ana.py の device_name の決まりに合わせる）
# no_src は、ana.py の infer_tx で送信元を推定できなかった ACK/CTS（自分の機器の分かどうか分からない）
NOT_OWN = {"external", "no_src", "unknown"}

# 自分の機器のうち、APの機器名（devices.csv の name）
AP_NAME = "AP_Pi3"

# 主な評価に使うチャネル（実験機器がいるチャネル）
MAIN_CH = "ch1"

# 表に使うエアタイムの列。airtime_ampdu は A-MPDU のプリアンブルを1回だけ数えた値（ana.py の group_ampdu）
AIR = "airtime_ampdu"

# ana.py の CSV を読む時の指定。proto 列の "null"（Null Data）などを、pandas が欠損値（NaN）に変えないようにする。
# 空欄だけを欠損値とみなす
READ_CSV = {"keep_default_na": False, "na_values": [""]}

# 管理・データフレームの (type, subtype) の名前（表を読みやすくするため）
FRAME_NAMES = {
  (0, 0): "AssocReq", (0, 1): "AssocResp", (0, 4): "ProbeReq", (0, 5): "ProbeResp",
  (0, 8): "Beacon", (0, 10): "Disassoc", (0, 11): "Auth", (0, 12): "Deauth", (0, 13): "Action",
  (2, 0): "Data", (2, 4): "Null", (2, 8): "QoSData", (2, 12): "QoSNull",
}


def add_condition(df):
  """file 列（ファイル名）から、条件・チャネル・日の列を作る"""
  parts = df["file"].str.replace(r"\.pcapng?$", "", regex=True).str.split("_", expand=True)
  for i, name in enumerate(NAME_PARTS):
    df[name] = parts[i]
  return df


def pct(airtime_us, duration_s):
  """エアタイム合計（マイクロ秒）を、占有率（%）に直す"""
  return airtime_us / 1e6 / duration_s * 100


# ============================================================
# 表を作る関数
# ============================================================

def total_occupancy(out_dir):
  """表1: 全送信元の合計の占有率（%）。条件×チャネル×日

  列: <日>（airtime_ampdu から。主に使う値）と <日>_raw（airtime から。A-MPDU を補正する前の値）
  """
  c = add_condition(pd.read_csv(out_dir / "summary_cast.csv", **READ_CSV))
  g = c.groupby(["cond", "ch", "day"])[["occupancy_ampdu", "occupancy"]].sum() * 100
  main = g["occupancy_ampdu"].unstack("day")
  raw = g["occupancy"].unstack("day").add_suffix("_raw")
  return pd.concat([main, raw], axis=1).round(2)


def own_breakdown(frames, path):
  """表2: 自分の機器だけの占有率（%）。宛先の種類、Beacon、再送、外部（参考）

  再送は2つ出す。retry: Retry ビットが立ったフレームだけ。retry_or_retx: Retry ビットか、
  シーケンス番号から見た再送（ana.py の retx）。この実験の AP は Retry ビットを立てずに再送するので、
  再送の量は retry_or_retx で見る（retry だけだと AP の再送がほとんど抜ける）。
  """
  d = frames
  dur = d["time"].max() - d["time"].min()
  own = d[~d["device"].isin(NOT_OWN)]
  ap_beacon = own[(own["device"] == AP_NAME) & (own["type"] == 0) & (own["subtype"] == 8)]
  return {
    "file": path.name,
    "own_total": pct(own[AIR].sum(), dur),
    "broadcast": pct(own.loc[own["cast"] == "broadcast", AIR].sum(), dur),
    "multicast": pct(own.loc[own["cast"] == "multicast", AIR].sum(), dur),
    "unicast": pct(own.loc[own["cast"] == "unicast", AIR].sum(), dur),
    "ap_beacon": pct(ap_beacon[AIR].sum(), dur),
    "retry": pct(own.loc[own["retry"], AIR].sum(), dur),
    "retry_or_retx": pct(own.loc[own["retry"] | own["retx"], AIR].sum(), dur),
    "external": pct(d.loc[d["device"] == "external", AIR].sum(), dur),
  }


def group_frames_after_beacon(frames, path):
  """表3: APのグループ宛てデータが、直前のBeaconから何ミリ秒後に送られたか

  STAが省電力で眠っていると、APはグループ宛てをためて、DTIMのBeaconの直後にまとめて送る。
  ばらばらに送っていれば、Beaconから5ミリ秒以内の割合は「5 ÷ Beacon間隔」程度になる。
  """
  ap = frames[frames["device"] == AP_NAME]
  beacons = ap[(ap["type"] == 0) & (ap["subtype"] == 8)]
  beacon_times = np.sort(beacons["time"].values)
  group = ap[(ap["type"] == 2) & (ap["cast"] != "unicast")]["time"].values
  if len(group) == 0 or len(beacon_times) == 0:
    return {"file": path.name, "group_frames": len(group)}
  idx = np.searchsorted(beacon_times, group) - 1
  ok = idx >= 0
  delay_ms = (group[ok] - beacon_times[idx[ok]]) * 1000
  interval_ms = beacons["beacon_int_tu"].mode().iloc[0] * 1.024
  return {
    "file": path.name,
    "group_frames": len(group),
    "median_ms_after_beacon": float(np.median(delay_ms)),
    "within_5ms_pct": float((delay_ms < 5).mean() * 100),
    "uniform_within_5ms_pct": 5 / interval_ms * 100,  # ばらばらに送った場合の目安
  }


def own_frame_kinds(frames, path):
  """表4: 自分の機器のフレームを、送信元×種類×宛先の種類×プロトコルで数える"""
  d = frames
  dur = d["time"].max() - d["time"].min()
  own = d[~d["device"].isin(NOT_OWN) & ~((d["type"] == 0) & (d["subtype"] == 8))]  # Beaconは表2で見る
  own = own.assign(kind=[FRAME_NAMES.get((t, s), f"{t}/{s}") for t, s in zip(own["type"], own["subtype"])])
  table = own.groupby(["device", "kind", "cast", "proto"], dropna=False).agg(
    frames=(AIR, "size"), airtime_us=(AIR, "sum")).reset_index()
  table["occupancy_pct"] = pct(table["airtime_us"], dur)
  table.insert(0, "file", path.name)
  return table


def response_upper(frames, path):
  """表7（補足）: 記録されていない応答フレームの推定エアタイムの占有率（%）。上限値（応答が必ず返ったと仮定）

  ana.py の airtime_resp_est 列を、応答を求めた送信の送信元（device）で分ける。
    own_block_ack_upper: 自分の機器が送った A-MPDU への Block Ack
    own_ack_upper:       自分の機器がまとめずに送ったユニキャストのデータへの ACK
    own_total_upper:     上の2つの合計
    external_upper:      外部の機器の送信への応答
  受信に失敗して応答が返らなかった送信の分も数えるので、実際の値はこれ以下になる。表1〜6 には足していない。
  """
  d = frames
  dur = d["time"].max() - d["time"].min()
  e = d[d["airtime_resp_est"].notna()]
  own = ~e["device"].isin(NOT_OWN)
  ampdu = e["ampdu_id"].notna()
  return {
    "file": path.name,
    "own_block_ack_upper": pct(e.loc[own & ampdu, "airtime_resp_est"].sum(), dur),
    "own_ack_upper": pct(e.loc[own & ~ampdu, "airtime_resp_est"].sum(), dur),
    "own_total_upper": pct(e.loc[own, "airtime_resp_est"].sum(), dur),
    "external_upper": pct(e.loc[e["device"] == "external", "airtime_resp_est"].sum(), dur),
  }


def power_save(frames, path):
  """表5: 自分の機器ごとの Null Data の件数と、PM=1（この後スリープに入る通知）の件数"""
  d = frames
  rows = []
  for device, g in d[~d["device"].isin(NOT_OWN)].groupby("device"):
    nulls = g[(g["type"] == 2) & g["subtype"].isin([4, 12])]
    rows.append({"file": path.name, "device": device, "frames": len(g),
                 "null": len(nulls), "null_pm1": int(nulls["pm"].sum())})
  return rows


# ============================================================
# 実行
# ============================================================

def main():
  parser = argparse.ArgumentParser()
  parser.add_argument("out_dir", help="ana.py の出力フォルダ")
  args = parser.parse_args()
  out_dir = Path(args.out_dir)
  report_dir = out_dir / "report"
  report_dir.mkdir(exist_ok=True)

  pd.set_option("display.width", 200)
  pd.set_option("display.max_rows", 200)

  # 表1（集計済みのCSVから作る）
  t1 = total_occupancy(out_dir)
  t1.to_csv(report_dir / "1_total_occupancy.csv")
  print("== 表1: 全送信元の合計の占有率（%）\n", t1)

  # 表2〜5（主なチャネルのファイルを1つずつ読む）
  usecols = ["file", "time", "type", "subtype", "cast", "device", AIR, "retry", "retx",
             "proto", "pm", "beacon_int_tu", "airtime_resp_est", "ampdu_id"]
  t2, t3, t4, t5, t7 = [], [], [], [], []
  for path in sorted(out_dir.glob(f"*_{MAIN_CH}_*.csv")):
    frames = pd.read_csv(path, usecols=usecols, low_memory=False, **READ_CSV)
    t2.append(own_breakdown(frames, path))
    t3.append(group_frames_after_beacon(frames, path))
    t4.append(own_frame_kinds(frames, path))
    t5.extend(power_save(frames, path))
    t7.append(response_upper(frames, path))

  t2 = pd.DataFrame(t2).round(3)
  t3 = pd.DataFrame(t3).round(1)
  t4 = pd.concat(t4, ignore_index=True).round(3)
  t5 = pd.DataFrame(t5)
  for name, table in [("2_own_breakdown", t2), ("3_group_after_beacon", t3),
                      ("4_own_frame_kinds", t4), ("5_power_save", t5)]:
    table.to_csv(report_dir / f"{name}.csv", index=False)

  print(f"\n== 表2: {MAIN_CH} の自分の機器だけの占有率（%）\n", t2.to_string(index=False))
  print("\n== 表3: APのグループ宛てデータとBeaconの間隔\n", t3.to_string(index=False))
  print("\n== 表5: Null Data と PM=1 の件数\n", t5.to_string(index=False))

  # 表6: APのBeacon取得率（ana.py の beacon_capture.csv から）
  b = add_condition(pd.read_csv(out_dir / "beacon_capture.csv", **READ_CSV))
  t6 = b[b["device"] == AP_NAME].pivot_table(index=["cond", "ch"], columns="day", values="rate_by_seq")
  t6 = (t6 * 100).round(1)
  t6.to_csv(report_dir / "6_ap_beacon_capture.csv")
  print("\n== 表6: APのBeacon取得率（%、シーケンス番号から）\n", t6)
  # 表7（補足）: 記録されていない応答フレームの推定（上限値）
  t7 = pd.DataFrame(t7).round(3)
  t7.to_csv(report_dir / "7_response_est_upper.csv", index=False)
  print(f"\n== 表7（補足）: {MAIN_CH} の記録されていない応答フレームの推定（%）"
        "\n   上限値（応答が必ず返ったと仮定）。表1〜6 の占有率には足していない\n", t7.to_string(index=False))

  print("\n表4（フレームの種類別）は", report_dir / "4_own_frame_kinds.csv", "を見てください")


if __name__ == "__main__":
  main()
