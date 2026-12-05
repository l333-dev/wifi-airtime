import argparse  # コマンドライン引数を扱う標準ライブラリ
import pandas as pd  # 表（DataFrame）を扱うライブラリ
from scapy.all import rdpcap, Dot11, RadioTap  # rdpcap: pcapを読んでパケットのリストを返す / Dot11: Wi-Fiフレーム / RadioTap: 電波情報


def parse_args():
  """コマンドラインで指定されたファイル名を受け取る"""
  parser = argparse.ArgumentParser()
  # 必須の引数。python ana.py ファイル名 の「ファイル名」にあたる
  parser.add_argument("pcapng", help="解析するpcapngファイル")
  return parser.parse_args()


def main():
  # 1. 引数からファイル名を取り出し、全パケットを読み込む
  args = parse_args()
  packets = rdpcap(args.pcapng)

  # 2. 1パケット=1行の辞書をためるリスト
  rows = []
  for p in packets:
    # Wi-Fi(802.11)でないパケットは飛ばす
    if not p.haslayer(Dot11):
      continue
    # パケットからWi-Fi部分だけを取り出す
    d = p[Dot11]
    rows.append({
      "time": float(p.time),  # 受信時刻（UNIX時刻・秒）
      "len": len(p),          # パケット全体の長さ（バイト）
      "type": d.type,         # 種別: 0=管理, 1=制御, 2=データ
      "subtype": d.subtype,   # サブ種別（例: 管理の8=Beacon）
      "src": d.addr2,         # 送信元MACアドレス
      "dst": d.addr1,         # 宛先MACアドレス
    })

  # 3. 辞書のリストを表に変換する
  df = pd.DataFrame(rows)
  print(df.head(10))             # 先頭10行を表示
  print(df.groupby("type").size())  # type ごとの件数を表示


# このファイルを直接実行した時だけ main() を動かす
if __name__ == "__main__":
  main()
