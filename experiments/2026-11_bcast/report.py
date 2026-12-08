"""2026年11月のブロードキャスト実験（file / idle / loop × ch1〜4 × 2日）の集計

ana.py が出したCSV（出力フォルダ）を読んで、この実験のための表を作る。
ana.py は汎用のツールなので、この実験だけの決まり（ファイル名の付け方、自分の機器の扱い）はここに書く。

使い方（リポジトリの一番上のフォルダで実行）:
  python ana.py captures -o out --devices devices.csv     # 先に ana.py で解析しておく
  python experiments/2026-11_bcast/report.py out          # この実験の表を作る

出力: <出力フォルダ>/report/ に CSV を保存し、画面にも表示する。

解析の方針（詳しくは README.md）:
  - 自分の機器に絞る。外部の機器の値は「参考」の列にだけ出す
  - 取りこぼしを補正する。補正前（airtime_ampdu）と、補正後の幅（airtime_corr〜airtime_corr_tx）を並べる
  - 占有率には、モニターと同じチャネル（ch_match = same）の行だけを入れる。別チャネルの混入は表1と表9に分けて出す
  - フレーム交換ごとのエアタイムを出す（表8）
"""

import argparse
import re
from pathlib import Path

import numpy as np
import pandas as pd


# ============================================================
# この実験だけの決まり
# ============================================================

# ファイル名「条件_チャネル_日_月_年.pcapng」（例: loop_ch1_26_11_2026.pcapng）の先頭3つ
NAME_PARTS = ["cond", "ch", "day"]

# 自分の機器ではない device の値（ana.py の device_name）
NOT_OWN = {"external", "no_src", "unknown"}

# AP の機器名（devices.csv の name）
AP_NAME = "AP_Pi3"

# 実験機器がいるチャネル
MAIN_CH = "ch1"

# 表に使うエアタイムの列
AIR = "airtime_ampdu"       # 補正前（記録されたフレームだけ）
CORR = "airtime_corr"       # 取りこぼしを補正（小さめ）
CORR_TX = "airtime_corr_tx" # 取りこぼしを補正（大きめ）

# CSV を読む時の指定。proto 列の "null" などを欠損値にせず、空欄だけを欠損値にする
READ_CSV = {"keep_default_na": False, "na_values": [""]}

# フレームの表（ana.py の <ファイル名>.csv）から読む列
USECOLS = ["file", "time", "type", "subtype", "cast", "device", AIR, CORR, CORR_TX, "retry", "retx",
           "proto", "pm", "beacon_int_tu", "airtime_resp_est", "ampdu_id", "ch_match", "bss_ch"]

# 管理・データフレームの (type, subtype) の名前
FRAME_NAMES = {
  (0, 0): "AssocReq", (0, 1): "AssocResp", (0, 4): "ProbeReq", (0, 5): "ProbeResp",
  (0, 8): "Beacon", (0, 10): "Disassoc", (0, 11): "Auth", (0, 12): "Deauth", (0, 13): "Action",
  (0, 14): "ActionNoAck",
  (2, 0): "Data", (2, 4): "Null", (2, 8): "QoSData", (2, 12): "QoSNull",
}


def add_condition(df):
  """file 列のファイル名から、条件（cond）・チャネル（ch）・日（day）の列を作る

  動作:
    拡張子（.pcapng、.pcap、.csv）を除き、"_" で分けた先頭の3つを NAME_PARTS の列に入れる。
    例: loop_ch1_26_11_2026.pcapng → cond = loop、ch = ch1、day = 26
  戻り値:
    列を足した表（df そのものを書き換えて返す）
  """
  parts = df["file"].str.replace(r"\.(pcapng?|csv)$", "", regex=True).str.split("_", expand=True)
  for i, name in enumerate(NAME_PARTS):
    df[name] = parts[i]
  return df


def pct(airtime_us, duration_s):
  """エアタイムの合計（マイクロ秒）を、観測時間（秒）に対する占有率（%）に直す"""
  return airtime_us / 1e6 / duration_s * 100


def duration(frames):
  """観測時間（秒）= 最初と最後のフレームの時刻差を返す（ana.py の summarize と同じ定義）"""
  return frames["time"].max() - frames["time"].min()


def is_own(frames):
  """自分の機器の行なら True（device が NOT_OWN の external / no_src / unknown 以外）"""
  return ~frames["device"].isin(NOT_OWN)


def owner(frames):
  """送信元の区分の列を返す。自分の機器は "own"、それ以外は device の値（external / no_src / unknown）のまま"""
  return frames["device"].where(~is_own(frames), "own")


# ============================================================
# 表を作る関数
# ============================================================

def own_occupancy(frames, path):
  """表1: 1ファイル分（条件×チャネル×日の1つ）の、自分の機器の占有率（%）を出す

  戻り値:
    1行分の辞書
      own_captured:     同じチャネル（ch_match = same）の、記録されたフレームだけの値（補正前。airtime_ampdu）
      own_corrected:    上を取りこぼしの分だけ割り戻した値（airtime_corr。番号単位の取得率で、小さめの補正）
      own_corrected_tx: 1回の送信ごとの取得率で割り戻した値（airtime_corr_tx。大きめの補正）。
                        本当の値は own_corrected との間にあるとみなす
      own_other_ch:     別チャネルから混ざった自分の機器のフレーム（ch_match = other。補正しない）
      own_unknown_ch:   チャネルが分からない自分の機器のフレーム（ch_match = unknown。補正しない）
  """
  dur = duration(frames)
  own = frames[is_own(frames)]
  same = own["ch_match"] == "same"
  return {
    "file": path.name,
    "own_captured": pct(own.loc[same, AIR].sum(), dur),
    "own_corrected": pct(own.loc[same, CORR].sum(), dur),
    "own_corrected_tx": pct(own.loc[same, CORR_TX].sum(), dur),
    "own_other_ch": pct(own.loc[own["ch_match"] == "other", AIR].sum(), dur),
    "own_unknown_ch": pct(own.loc[own["ch_match"] == "unknown", AIR].sum(), dur),
  }


def own_breakdown(frames, path):
  """表2: 1ファイル分の、自分の機器だけの占有率（%）を、宛先の種類・AP の Beacon・再送に分けて出す

  動作:
    同じチャネル（ch_match = same）の自分の機器の行を、次の部分に分け、それぞれ3つの値を出す。
      部分: own_total（全体）、broadcast、multicast、unicast、ap_beacon（AP の Beacon）、
            retry（Retry ビットが立ったフレーム）、retry_or_retx（Retry ビットか、ana.py の retx）
      値:   <部分>（補正前）、<部分>_corr（小さめの補正）、<部分>_corr_tx（大きめの補正）
    この実験の AP は Retry ビットを立てずに再送するので、再送の量は retry_or_retx で見る。
    external_ref は参考値（外部の機器の、同じチャネルの記録されたフレームだけの値。拾えない分が多いので下限）。
  戻り値:
    1行分の辞書
  """
  d = frames
  dur = duration(d)
  same = d[d["ch_match"] == "same"]
  own = same[is_own(same)]
  parts = {
    "own_total": own.index,
    "broadcast": own.index[own["cast"] == "broadcast"],
    "multicast": own.index[own["cast"] == "multicast"],
    "unicast": own.index[own["cast"] == "unicast"],
    "ap_beacon": own.index[(own["device"] == AP_NAME) & (own["type"] == 0) & (own["subtype"] == 8)],
    "retry": own.index[own["retry"]],
    "retry_or_retx": own.index[own["retry"] | own["retx"]],
  }
  row = {"file": path.name}
  for name, idx in parts.items():
    row[name] = pct(own.loc[idx, AIR].sum(), dur)
    row[name + "_corr"] = pct(own.loc[idx, CORR].sum(), dur)
    row[name + "_corr_tx"] = pct(own.loc[idx, CORR_TX].sum(), dur)
  row["external_ref"] = pct(same.loc[same["device"] == "external", AIR].sum(), dur)
  return row


def group_frames_after_beacon(frames, path):
  """表3: AP のグループ宛てデータが、直前の Beacon から何ミリ秒後に送られたかを調べる

  意味:
    STA が省電力で眠っていると、AP はグループ宛てをためて、DTIM の Beacon の直後にまとめて送る。
    ばらばらに送っていれば、Beacon から 5ms 以内の割合は「5 ÷ Beacon 間隔」程度になる。
  動作:
    AP が送ったブロードキャスト・マルチキャストのデータフレームごとに、その直前の AP の Beacon を探し、時刻差を出す。
  戻り値:
    1行分の辞書（group_frames: 件数、median_ms_after_beacon: 時刻差の中央値、within_5ms_pct: 5ms 以内の割合、
    uniform_within_5ms_pct: ばらばらに送った場合の目安）。グループ宛てか Beacon が無ければ件数だけ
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
  """表4: 自分の機器のフレームを、機器×種類×宛先の種類×プロトコルで数え、占有率を出す

  同じチャネルのフレームだけ。Beacon は表2で見るので除く。
  戻り値:
    表（列: file, device, kind, cast, proto, frames, airtime_us, airtime_corr_us, occupancy_pct, occupancy_corr_pct）
  """
  d = frames
  dur = duration(d)
  own = d[is_own(d) & (d["ch_match"] == "same") & ~((d["type"] == 0) & (d["subtype"] == 8))]  # Beaconは表2で見る
  own = own.assign(kind=[FRAME_NAMES.get((t, s), f"{t}/{s}") for t, s in zip(own["type"], own["subtype"])])
  table = own.groupby(["device", "kind", "cast", "proto"], dropna=False).agg(
    frames=(AIR, "size"), airtime_us=(AIR, "sum"), airtime_corr_us=(CORR, "sum")).reset_index()
  table["occupancy_pct"] = pct(table["airtime_us"], dur)
  table["occupancy_corr_pct"] = pct(table["airtime_corr_us"], dur)
  table.insert(0, "file", path.name)
  return table


def response_upper(frames, path):
  """表7（補足）: 記録されていない応答フレームの推定エアタイムの占有率（%）を出す。上限値

  動作:
    ana.py の airtime_resp_est 列（応答が必ず返ったと仮定した推定）を、応答を求めた送信の送信元（device）で分ける。
    同じチャネルのフレームだけ。受信に失敗して応答が返らなかった送信の分も数えるので、実際の値はこれ以下になる。
    表1〜6 には足していない。
  戻り値:
    1行分の辞書
      own_block_ack_upper: 自分の機器が送った A-MPDU への Block Ack
      own_ack_upper:       自分の機器がまとめずに送ったユニキャストのデータへの ACK
      own_total_upper:     上の2つの合計
      external_upper:      外部の機器の送信への応答（参考）
  """
  d = frames
  dur = duration(d)
  e = d[d["airtime_resp_est"].notna()]
  if "ch_match" in e.columns:
    e = e[e["ch_match"] == "same"]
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
  """表5: 自分の機器ごとに、Null Data の件数と、そのうち PM=1（この後スリープに入る通知）の件数を数える

  同じチャネルのフレームだけ。
  戻り値:
    行の辞書のリスト（列: file, device, frames, null, null_pm1）
  """
  d = frames[frames["ch_match"] == "same"]
  rows = []
  for device, g in d[is_own(d)].groupby("device"):
    nulls = g[(g["type"] == 2) & g["subtype"].isin([4, 12])]
    rows.append({"file": path.name, "device": device, "frames": len(g),
                 "null": len(nulls), "null_pm1": int(nulls["pm"].sum())})
  return rows


def own_exchanges(exchanges, durations):
  """表8: 自分の機器が始めたフレーム交換を、まとめて1回あたりのエアタイムと占有率を出す

  動作:
    ana.py の exchanges.csv（1行 = 1つのフレーム交換）から、主なチャネル（MAIN_CH）で、
    同じチャネル（ch_match = same）の、自分の機器のフレーム交換だけを残し、
    ファイル×機器×宛先の種類×フレームの並び（pattern）でまとめる。
  引数:
    exchanges: exchanges.csv の表
    durations: {ファイル名: 観測時間（秒）}
  戻り値:
    表（ファイルごとに、占有率の大きい順）
      exchanges:             記録されたフレーム交換の数
      exchanges_corr:        取りこぼしを補正した数（weight の合計）
      total_us_mean:         1回あたりのエアタイム（記録されたフレーム＋記録されていない応答の推定＋SIFS。µs）
      airtime_us_mean, resp_est_us_mean, sifs_us_mean: その内訳（resp_est は上限値）
      retry_pct:             再送のフレームを含むフレーム交換の割合（%）
      occupancy_corr_pct:    total_us × weight の合計 ÷ 観測時間（%。小さめの補正）
      occupancy_corr_tx_pct: total_us × weight_tx の合計 ÷ 観測時間（%。大きめの補正）
    DIFS・バックオフは含まない。
  """
  x = add_condition(exchanges.copy())
  x = x[(x["ch"] == MAIN_CH) & (x["ch_match"] == "same") & ~x["device"].isin(NOT_OWN)]
  if "weight_tx" not in x.columns:
    x["weight_tx"] = x["weight"]
  x = x.assign(_w_total=x["total_us"] * x["weight"], _w_total_tx=x["total_us"] * x["weight_tx"])
  t = x.groupby(["file", "device", "cast", "pattern"], dropna=False).agg(
    exchanges=("xchg_id", "size"),
    exchanges_corr=("weight", "sum"),
    total_us_mean=("total_us", "mean"),
    airtime_us_mean=("airtime_us", "mean"),
    resp_est_us_mean=("resp_est_us", "mean"),
    sifs_us_mean=("sifs_us", "mean"),
    retry_pct=("retry_or_retx", lambda s: s.astype(bool).mean() * 100),
    _w_total=("_w_total", "sum"),
    _w_total_tx=("_w_total_tx", "sum"),
  ).reset_index()
  t["occupancy_corr_pct"] = pct(t["_w_total"], t["file"].map(durations))
  t["occupancy_corr_tx_pct"] = pct(t["_w_total_tx"], t["file"].map(durations))
  return t.drop(columns=["_w_total", "_w_total_tx"]).sort_values(["file", "occupancy_corr_pct"], ascending=[True, False])


def other_channel(frames, path):
  """表9: 1ファイル分の、別チャネルの混入を記録する

  動作:
    全部の行を、送信元の区分（owner。own / external / no_src）× ch_match × BSS のチャネル（bss_ch）でまとめ、
    件数と占有率（記録されたフレームだけ。補正しない）を出す。
    ch_match が other の行は、モニターとは別のチャネルで送られた電波が、チャネルの重なりで記録されたもの。
    表1〜8 の占有率（同じチャネルだけ）には入れず、ここに分けて出す。
  戻り値:
    表（列: file, owner, ch_match, bss_ch, frames, airtime_us, occupancy_pct）
  """
  dur = duration(frames)
  d = frames.assign(owner=owner(frames))
  t = d.groupby(["owner", "ch_match", "bss_ch"], dropna=False).agg(
    frames=(AIR, "size"), airtime_us=(AIR, "sum")).reset_index()
  t["occupancy_pct"] = pct(t["airtime_us"], dur)
  t.insert(0, "file", path.name)
  return t


# ============================================================
# 実行
# ============================================================

def main():
  """ana.py の出力フォルダを読み、この実験の表1〜9 を作って report/ に保存し、画面にも表示する

  動作:
    1. 「条件_chN_日_月_年.csv」のフレームの表を1つずつ読み、全チャネル分の表1・表9と、
       主なチャネル（MAIN_CH）分の表2〜5・表7を作る
    2. ana.py の beacon_capture.csv から表6（AP の Beacon 取得率）を作る
    3. ana.py の exchanges.csv から表8（フレーム交換）を作る
  """
  parser = argparse.ArgumentParser()
  parser.add_argument("out_dir", help="ana.py の出力フォルダ")
  args = parser.parse_args()
  out_dir = Path(args.out_dir)
  report_dir = out_dir / "report"
  report_dir.mkdir(exist_ok=True)

  pd.set_option("display.width", 220)
  pd.set_option("display.max_rows", 200)
  pd.set_option("display.max_columns", 40)

  t1, t2, t3, t4, t5, t7, t9 = [], [], [], [], [], [], []
  durations = {}
  # フレームの表（条件_chN_日_月_年.csv）だけを読む。summary_ch_match.csv などは除く
  paths = sorted(p for p in out_dir.glob("*.csv") if re.fullmatch(r"[a-z]+_ch\d+_\d+_\d+_\d+\.csv", p.name))
  for path in paths:
    frames = pd.read_csv(path, usecols=USECOLS, low_memory=False, **READ_CSV)
    durations[frames["file"].iloc[0]] = duration(frames)
    t1.append(own_occupancy(frames, path))
    t9.append(other_channel(frames, path))
    if f"_{MAIN_CH}_" not in path.name:
      continue
    t2.append(own_breakdown(frames, path))
    t3.append(group_frames_after_beacon(frames, path))
    t4.append(own_frame_kinds(frames, path))
    t5.extend(power_save(frames, path))
    t7.append(response_upper(frames, path))

  # 表1: 自分の機器の占有率（条件×チャネル×日）
  t1 = add_condition(pd.DataFrame(t1))
  t1 = t1[NAME_PARTS + [c for c in t1.columns if c.startswith("own_")]].round(3)
  t1.to_csv(report_dir / "1_own_occupancy.csv", index=False)
  print("== 表1: 自分の機器の占有率（%）。captured: 補正前、corrected 〜 corrected_tx: 取りこぼしを補正（小さめ〜大きめ）、"
        "other_ch: 別チャネルから混ざった分（補正しない）\n",
        t1.pivot_table(index=["cond", "ch"], columns="day",
                       values=["own_captured", "own_corrected", "own_corrected_tx", "own_other_ch"]).round(3))

  t2 = pd.DataFrame(t2).round(3)
  t3 = pd.DataFrame(t3).round(1)
  t4 = pd.concat(t4, ignore_index=True).round(3)
  t5 = pd.DataFrame(t5)
  for name, table in [("2_own_breakdown", t2), ("3_group_after_beacon", t3),
                      ("4_own_frame_kinds", t4), ("5_power_save", t5)]:
    table.to_csv(report_dir / f"{name}.csv", index=False)

  print(f"\n== 表2: {MAIN_CH} の自分の機器だけの占有率（%。同じチャネルのフレーム。_corr は取りこぼしを補正）\n",
        t2.to_string(index=False))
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

  # 表8: 自分の機器のフレーム交換ごとのエアタイム
  exchanges = pd.read_csv(out_dir / "exchanges.csv", low_memory=False, **READ_CSV)
  t8 = own_exchanges(exchanges, durations).round(3)
  t8.to_csv(report_dir / "8_own_exchanges.csv", index=False)
  print(f"\n== 表8: {MAIN_CH} の自分の機器のフレーム交換（1回あたりのエアタイム µs。占有率の大きい順に上位）")
  for file, g in t8.groupby("file", sort=True):
    print(f"-- {file}\n", g.drop(columns="file").head(8).to_string(index=False))

  # 表9: 別チャネルの混入の記録
  t9 = pd.concat(t9, ignore_index=True).round(4)
  t9.to_csv(report_dir / "9_other_channel.csv", index=False)
  t9s = add_condition(t9.copy()).pivot_table(index=["cond", "ch", "day"], columns=["owner", "ch_match"],
                                            values="occupancy_pct", aggfunc="sum").round(3)
  print("\n== 表9: 送信元×チャネルの一致（%。other が別チャネルから混ざった分。詳しくは 9_other_channel.csv）\n", t9s)

  print("\n表4（フレームの種類別）は", report_dir / "4_own_frame_kinds.csv", "を見てください")


if __name__ == "__main__":
  main()
