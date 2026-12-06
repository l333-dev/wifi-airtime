import argparse  # コマンドライン引数（python ana.py の後ろに書く指定）を扱う標準ライブラリ
import math  # 切り上げ(math.ceil)に使う標準ライブラリ
from pathlib import Path  # フォルダやファイルのパスを扱う標準ライブラリ

import pandas as pd  # 表（DataFrame）を扱うライブラリ。集計やCSV保存に使う
from scapy.all import rdpcap, Dot11, RadioTap  # rdpcap: pcapを読んでパケットのリストを返す / Dot11: Wi-Fiフレーム / RadioTap: 電波情報


def calc_airtime(frame_len, rate, chflags, short_preamble=False):
  """フレーム1つの送信時間（マイクロ秒）を返す。求められなければ None。

  frame_len: 802.11フレームの長さ（バイト）
  rate: 送信速度（Mbps）
  chflags: 変調方式を表す文字列（"CCK+2GHz" や "OFDM+2GHz"）
  short_preamble: Trueなら、CCKでショートプリアンブルとして計算する
  """
  # 長さか速度が分からないフレームは、時間を計算できない
  if frame_len is None or rate is None:
    return None

  # --- CCK（1, 5.5 Mbps など。古い方式でプリアンブルが長い）---
  if "CCK" in chflags:
    # 先頭に付く固定部分（プリアンブル + PLCPヘッダ）の長さ
    if short_preamble and rate != 1.0:
      header = 96   # ショートプリアンブル(72) + ヘッダ(24)。1Mbpsでは使えない
    else:
      header = 192  # ロングプリアンブル(144) + ヘッダ(48)
    # データ部の時間 = ビット数 ÷ 速度。端数は切り上げる
    return header + math.ceil(frame_len * 8 / rate)

  # --- OFDM（6, 24 Mbps など。2.4GHzのERP-OFDM）---
  if "OFDM" in chflags:
    # 1シンボル（4マイクロ秒）で運べるビット数。6Mbps→24、24Mbps→96
    bits_per_symbol = rate * 4
    # 送るビット数 = SERVICE(16) + データ(8×長さ) + TAIL(6)。必要なシンボル数は切り上げ
    n_sym = math.ceil((16 + 8 * frame_len + 6) / bits_per_symbol)
    # 20(プリアンブル+SIGNAL) + シンボル数×4 + 6(2.4GHzの信号拡張)
    return 20 + n_sym * 4 + 6

  # 上のどちらでもない方式は、計算の対象外
  return None


def parse_args():
  """コマンドラインで指定されたフォルダと出力先を受け取る"""
  parser = argparse.ArgumentParser()
  # 必須の引数。python ana.py フォルダ名 の「フォルダ名」にあたる
  parser.add_argument("input_dir", help="キャプチャファイルが入っているフォルダ")
  # 任意の引数。-o フォルダ名 で指定する。省略すると "out" になる
  parser.add_argument("-o", "--output", default="out", help="CSVの保存先フォルダ（既定: out）")
  return parser.parse_args()


def analyze_file(path):
  """1つのキャプチャファイルを、1フレーム1行の表(DataFrame)にして返す"""
  # pcap/pcapngを読み込み、全パケットをリストにする（rdpcapは文字列のパスを受け取る）
  packets = rdpcap(str(path))

  # 1パケット=1行の辞書をためるリスト。最後に表へ変換する
  rows = []
  for p in packets:
    # Wi-Fi(802.11)でないパケットは飛ばす
    if not p.haslayer(Dot11):
      continue
    # d: Wi-Fi部分（種別やアドレス）、r: 電波情報の辞書（RadioTapが無ければ空）
    d = p[Dot11]
    r = p[RadioTap].fields if p.haslayer(RadioTap) else {}
    rows.append({
      "file": path.name,      # どのファイル由来か（複数ファイルを結合した時に追えるように）
      "time": float(p.time),  # 受信時刻（UNIX時刻・秒）。複数の機器をまたぐ時間比較にはこれを使う
      "len": len(p),          # パケット全体の長さ（バイト）。RadioTapヘッダを含む
      "frame_len": len(p) - r.get("len", 0),  # 802.11フレームの長さ。全体からRadioTapヘッダ分を引く
      "type": d.type,         # 種別: 0=管理, 1=制御, 2=データ
      "subtype": d.subtype,   # サブ種別（例: 管理の8=Beacon）
      "src": d.addr2,         # 送信元MACアドレス（制御フレームではNoneのことがある）
      "dst": d.addr1,         # 宛先MACアドレス（ff:ff:...ならブロードキャスト）
      "rate": r.get("Rate"),                   # 送信速度（Mbps）。無ければNone
      "freq": r.get("ChannelFrequency"),       # 周波数（MHz）。2412ならチャネル1
      "rssi": r.get("dBm_AntSignal"),          # 受信信号強度（dBm）。0に近いほど強い
      "mac_ts": r.get("mac_timestamp"),        # 機器の内部時計（マイクロ秒）。機器をまたぐ比較には使えない
      "chflags": str(r.get("ChannelFlags")),   # 変調方式（CCK、OFDM など）を文字列にしたもの
    })

  # 辞書のリストを表に変換する
  df = pd.DataFrame(rows)
  # Wi-Fiフレームが1つも無いファイルは、列が無く以降の処理で落ちるので、ここで返す
  if df.empty:
    return df
  # 各行のフレーム長・速度・変調方式から、送信時間（マイクロ秒）を計算して列に足す
  df["airtime"] = [calc_airtime(f, rt, c) for f, rt, c in zip(df["frame_len"], df["rate"], df["chflags"])]
  return df


def main():
  # 1. 入力フォルダと出力先を決める
  args = parse_args()
  input_dir = Path(args.input_dir)
  output_dir = Path(args.output)
  output_dir.mkdir(parents=True, exist_ok=True)  # 出力先が無ければ作る（あってもエラーにしない）

  # 2. フォルダ内のキャプチャファイル（.pcapng と .pcap）を名前順に集める
  files = sorted(list(input_dir.glob("*.pcapng")) + list(input_dir.glob("*.pcap")))
  if not files:
    print("キャプチャファイルが見つかりません:", input_dir)
    return

  # 3. ファイルごとに解析し、CSVに保存する
  frames = []  # 各ファイルの表をためておくリスト（あとで結合する）
  for path in files:
    print("解析中:", path.name)
    df = analyze_file(path)
    if df.empty:
      print("  Wi-Fiフレームがありません。飛ばします")
      continue
    # path.stem は拡張子を除いたファイル名。index=False で行番号の列を付けない
    df.to_csv(output_dir / (path.stem + ".csv"), index=False)
    frames.append(df)

  # 全ファイルが空だった場合は、結合できないのでここで終わる
  if not frames:
    print("解析できるファイルがありませんでした")
    return

  # 4. 全ファイルを縦に結合して1つのCSVにも保存し、type別のairtime合計を表示する
  all_df = pd.concat(frames, ignore_index=True)
  all_df.to_csv(output_dir / "all.csv", index=False)
  print(all_df.groupby("type")["airtime"].sum() / 1e6)  # マイクロ秒を秒に直した合計
  print("保存しました:", output_dir)


# このファイルを直接実行した時だけ main() を動かす（他のファイルからimportされた時は動かさない）
if __name__ == "__main__":
  main()
