"""無線LANキャプチャ(pcap/pcapng)から、フレームごとのエアタイムを計算して集計する。

使い方:
  python ana.py キャプチャのフォルダ [-o 出力フォルダ] [--devices 機器対応表.csv]

出力（すべて出力フォルダに保存）:
  <ファイル名>.csv        1フレーム1行の表（ファイルごと）
  all.csv                 全ファイルの表を縦につないだもの（集計には使わない）
  summary_type.csv        ファイル×type別の占有時間・占有率
  summary_cast.csv        ファイル×宛先の種類（ブロードキャスト等）別
  summary_device.csv      ファイル×送信元の機器別

エアタイムの定義:
  フレーム1つの送信時間（プリアンブル＋ヘッダ＋データ）だけを数える。
  SIFS/DIFS/バックオフなど、フレームの間の待ち時間は含まない。
"""

import argparse  # コマンドライン引数（python ana.py の後ろに書く指定）を扱う標準ライブラリ
import math  # 切り上げ(math.ceil)に使う標準ライブラリ
from pathlib import Path  # フォルダやファイルのパスを扱う標準ライブラリ

import pandas as pd  # 表（DataFrame）を扱うライブラリ。集計やCSV保存に使う
from scapy.all import PcapReader, Dot11, RadioTap  # PcapReader: pcapを1パケットずつ読む / Dot11: Wi-Fiフレーム / RadioTap: 電波情報


# ============================================================
# 設定値（あとで変えたくなったら、ここを書き換える）
# ============================================================

# RadioTapの Flags の各ビットの意味（IEEE/radiotapの定義）
FLAG_SHORT_PREAMBLE = 0x02  # このビットが立っていれば、ショートプリアンブルで送られている
FLAG_FCS = 0x10             # このビットが立っていれば、キャプチャデータの末尾にFCSが入っている
FLAG_BAD_FCS = 0x40         # このビットが立っていれば、受信時にFCSが合わなかった（壊れたフレーム）
FCS_LEN = 4                 # FCS（誤り検出用の符号）の長さ（バイト）

# 信号拡張（Signal Extension）。2.4GHz帯のOFDM系（ERP-OFDM、HT）だけ、フレームの最後に6マイクロ秒付く
# 5GHz帯では付かない。周波数がこの値（MHz）未満なら2.4GHz帯とみなす
SIGNAL_EXTENSION_US = 6
FREQ_5GHZ_START = 3000

BROADCAST = "ff:ff:ff:ff:ff:ff"  # ブロードキャストの宛先アドレス

# 集計の切り口。ここに列名を足すと、summary_<列名>.csv が増える
GROUP_KEYS = ["type", "cast", "device", "retry"]

# CCK/DSSS で使われる速度（Mbps）。これ以外の速度は OFDM として計算する
# （ChannelFlags の "Dynamic_CCK_OFDM" に "CCK" の文字が含まれるため、文字列では判定しない）
CCK_RATES = {1.0, 2.0, 5.5, 11.0}

# HT(802.11n)で、1空間ストリーム・1シンボルあたりに運べるデータビット数（MCS 0〜7）
# 規格（IEEE 802.11-2020 19章）の表の値。20MHz と 40MHz で違う
HT_BITS_20MHZ = [26, 52, 78, 104, 156, 208, 234, 260]
HT_BITS_40MHZ = [54, 108, 162, 216, 324, 432, 486, 540]

# HT-LTF（チャネル推定用の信号）の数。空間ストリーム数で決まる（3ストリームでも4個）
HT_LTF_COUNT = {1: 1, 2: 2, 3: 4, 4: 4}


# ============================================================
# エアタイムの計算（すべてマイクロ秒で返す）
# ============================================================

def airtime_cck(frame_len, rate, short_preamble):
  """CCK/DSSS（1, 2, 5.5, 11 Mbps。古い方式）の送信時間"""
  # 先頭に付く固定部分（プリアンブル + PLCPヘッダ）の長さ
  if short_preamble and rate != 1.0:
    header = 96   # ショートプリアンブル(72) + ヘッダ(24)。1Mbpsでは使えない
  else:
    header = 192  # ロングプリアンブル(144) + ヘッダ(48)
  # データ部の時間 = ビット数 ÷ 速度。端数は切り上げる
  return header + math.ceil(frame_len * 8 / rate)


def signal_extension(freq):
  """信号拡張の長さ（マイクロ秒）を返す。2.4GHz帯なら6、5GHz帯なら0

  freq: 周波数（MHz）。分からない（None）時は、この研究の前提の2.4GHz帯とみなす
  """
  if freq is not None and freq >= FREQ_5GHZ_START:
    return 0
  return SIGNAL_EXTENSION_US


def airtime_ofdm(frame_len, rate, freq):
  """OFDM（6〜54 Mbps。2.4GHzのERP-OFDM＝802.11g、5GHzの802.11a）の送信時間"""
  # 1シンボル（4マイクロ秒）で運べるビット数。6Mbps→24、24Mbps→96
  bits_per_symbol = rate * 4
  # 送るビット数 = SERVICE(16) + データ(8×長さ) + TAIL(6)。必要なシンボル数は切り上げ
  n_sym = math.ceil((16 + 8 * frame_len + 6) / bits_per_symbol)
  # 20(プリアンブル+SIGNAL) + シンボル数×4 + 信号拡張（2.4GHzのみ6）
  return 20 + n_sym * 4 + signal_extension(freq)


def airtime_ht(frame_len, mcs, bw40, short_gi, freq):
  """HT-mixed（802.11n）の送信時間。MCS 0〜31 に対応。範囲外なら None

  mcs: MCS番号。0〜7 は1ストリーム、8〜15 は2ストリーム…
  bw40: Trueなら40MHz幅、Falseなら20MHz幅
  short_gi: Trueならショートガードインターバル（1シンボル3.6マイクロ秒）
  freq: 周波数（MHz）。信号拡張を足すかどうかの判定に使う

  まだ補正していない点（HTユニキャストが実際に取れてから対応する）:
    - LDPC（fec列が1）のフレームは TAIL(6ビット) が無いが、ここでは足している
    - STBC（stbc列が1以上）のフレームはシンボル数を偶数に切り上げるが、ここではしていない
  """
  if mcs is None or not 0 <= mcs <= 31:
    return None
  streams = mcs // 8 + 1  # 空間ストリーム数
  table = HT_BITS_40MHZ if bw40 else HT_BITS_20MHZ
  bits_per_symbol = table[mcs % 8] * streams

  # 先頭の固定部分: L-STF(8) + L-LTF(8) + L-SIG(4) + HT-SIG(8) + HT-STF(4) + HT-LTF(4×個数)
  preamble = 8 + 8 + 4 + 8 + 4 + 4 * HT_LTF_COUNT[streams]

  # データのシンボル数。SERVICE(16) + データ(8×長さ) + TAIL(6) を切り上げで割る
  n_sym = math.ceil((16 + 8 * frame_len + 6) / bits_per_symbol)
  if short_gi:
    # ショートGIは1シンボル3.6マイクロ秒。合計は4マイクロ秒単位に切り上げる（規格の決まり）
    data_time = 4 * math.ceil(n_sym * 3.6 / 4)
  else:
    data_time = n_sym * 4

  # 最後に信号拡張（2.4GHzのみ6）を足す
  return preamble + data_time + signal_extension(freq)


def calc_airtime(frame_len, rate, short_preamble, mcs, bw40, short_gi, freq):
  """フレームの方式を見分けて、上の3つの計算のどれかを呼ぶ。計算できなければ None"""
  if frame_len is None:
    return None
  # MCS番号があれば HT（rate は入っていない）
  if mcs is not None:
    return airtime_ht(frame_len, mcs, bw40, short_gi, freq)
  if rate is None:
    return None
  # 速度で方式を見分ける。1/2/5.5/11 Mbps は CCK、それ以外（6〜54 Mbps）は OFDM
  # CCK は信号拡張が無いので freq を渡さない
  if rate in CCK_RATES:
    return airtime_cck(frame_len, rate, short_preamble)
  return airtime_ofdm(frame_len, rate, freq)


# ============================================================
# 分類
# ============================================================

def classify_cast(dst):
  """宛先MACアドレスから、broadcast / multicast / unicast を判定する"""
  if dst is None:
    return "unknown"
  dst = dst.lower()
  # ブロードキャストも次のマルチキャスト判定に当てはまるので、先に調べる
  if dst == BROADCAST:
    return "broadcast"
  # 先頭オクテット（最初の2文字）の最下位ビットが1ならマルチキャスト
  first_octet = int(dst.split(":")[0], 16)
  if first_octet & 1:
    return "multicast"
  return "unicast"


def load_devices(path):
  """機器対応表のCSV（列: mac, name）を読み、{MACアドレス: 機器名} の辞書を返す

  path が None（--devices を指定しなかった）なら None を返す。
  CSVの中で # から始まる行はコメントとして無視する。
  """
  if path is None:
    return None
  table = pd.read_csv(path, dtype=str, comment="#")
  return {mac.strip().lower(): name.strip() for mac, name in zip(table["mac"], table["name"])}


def device_name(src, devices):
  """送信元MACアドレスを機器名に置き換える

  対応表なし → "unknown"、送信元が無いフレーム（ACKなど）→ "no_src"、
  対応表に無いアドレス → "external"（自分の機器以外の電波）
  """
  if devices is None:
    return "unknown"
  if src is None:
    return "no_src"
  return devices.get(src.lower(), "external")


# ============================================================
# 1ファイルの解析と集計
# ============================================================

def analyze_file(path, devices):
  """1つのキャプチャファイルを、1フレーム1行の表(DataFrame)にして返す"""
  rows = []  # 1パケット=1行の辞書をためるリスト。最後に表へ変換する

  # PcapReader は1パケットずつ読む（大きなファイルでもメモリを使い切らない）
  with PcapReader(str(path)) as reader:
    for p in reader:
      # Wi-Fi(802.11)でないパケットは飛ばす
      if not p.haslayer(Dot11):
        continue
      # d: Wi-Fi部分（種別やアドレス）、r: 電波情報の辞書（RadioTapが無ければ空）
      d = p[Dot11]
      r = p[RadioTap].fields if p.haslayer(RadioTap) else {}

      # Flags を数値にする（無ければ0）。各ビットの意味は上の設定値を参照
      flags = int(r.get("Flags") or 0)
      short_preamble = bool(flags & FLAG_SHORT_PREAMBLE)
      bad_fcs = bool(flags & FLAG_BAD_FCS)

      # 802.11フレームの長さ = 全体 - RadioTapヘッダ
      frame_len = len(p) - r.get("len", 0)
      # FCSがキャプチャに含まれていなければ、実際に送られた4バイト分を足す
      fcs_added = not (flags & FLAG_FCS)
      if fcs_added:
        frame_len += FCS_LEN

      # HT(802.11n)の情報。HTでないフレームでは None になる
      mcs = r.get("MCS_index")
      bw40 = r.get("MCS_bandwidth") == 1   # 0=20MHz, 1=40MHz
      short_gi = r.get("guard_interval") == 1  # 0=ロングGI, 1=ショートGI
      fec = r.get("FEC_type")        # 誤り訂正の方式: 0=BCC, 1=LDPC（HTでなければ None）
      stbc = r.get("STBC_streams")   # STBCのストリーム数: 0=STBCなし（HTでなければ None）

      rate = r.get("Rate")
      freq = r.get("ChannelFrequency")
      chflags = str(r.get("ChannelFlags"))

      rows.append({
        "file": path.name,      # どのファイル由来か
        "time": float(p.time),  # 受信時刻（UNIX時刻・秒）。複数の機器をまたぐ時間比較にはこれを使う
        "len": len(p),          # パケット全体の長さ（バイト）。RadioTapヘッダを含む
        "frame_len": frame_len, # 送信された802.11フレームの長さ（FCS込み）
        "fcs_added": fcs_added, # Trueなら、FCSの4バイトを計算で足した
        "bad_fcs": bad_fcs,     # Trueなら、受信時にFCSが合わなかった（壊れたフレーム）
        "type": d.type,         # 種別: 0=管理, 1=制御, 2=データ
        "subtype": d.subtype,   # サブ種別（例: 管理の8=Beacon）
        "retry": bool(d.FCfield.retry),  # 再送フレームなら True（Frame Control の Retry ビット）
        "src": d.addr2,        # 送信元MACアドレス（ACKなど制御フレームではNoneのことがある）
        "dst": d.addr1,         # 宛先MACアドレス
        "cast": classify_cast(d.addr1),          # broadcast / multicast / unicast
        "device": device_name(d.addr2, devices), # 送信元の機器名（対応表から）
        "rate": rate,                            # 送信速度（Mbps）。HTでは None
        "mcs": mcs,                              # HTのMCS番号。HTでなければ None
        "bw40": bw40,                            # HTで40MHz幅なら True
        "short_gi": short_gi,                    # HTでショートGIなら True
        "fec": fec,                              # HTの誤り訂正: 0=BCC, 1=LDPC（計算はまだBCC前提）
        "stbc": stbc,                            # HTのSTBC: 0=なし（計算はまだSTBCなし前提）
        "short_preamble": short_preamble,        # CCKでショートプリアンブルなら True
        "freq": freq,                            # 周波数（MHz）。2412ならチャネル1
        "rssi": r.get("dBm_AntSignal"),          # 受信信号強度（dBm）。0に近いほど強い
        "mac_ts": r.get("mac_timestamp"),        # 機器の内部時計（マイクロ秒）。機器をまたぐ比較には使えない
        "chflags": chflags,                      # 変調方式（CCK、OFDM など）
        # 送信時間（マイクロ秒）。表にする前（ここ）で計算する
        "airtime": calc_airtime(frame_len, rate, short_preamble, mcs, bw40, short_gi, freq),
      })

  return pd.DataFrame(rows)


def report_missing(df):
  """エアタイムを計算できなかったフレームの件数と内訳を表示する

  これらは集計の合計から外れるので、多い時は計算方式の追加が必要。
  """
  missing = df[df["airtime"].isna()]
  if missing.empty:
    return
  print(f"  エアタイムを計算できないフレーム: {len(missing)}件（集計から外れます）")
  # dropna=False で、None の値も1つの分類として数える
  print(missing.groupby(["type", "subtype", "chflags"], dropna=False).size().to_string())


def summarize(df, key):
  """1ファイル分の表を key（type、cast、device など）ごとに集計する

  占有率 = その分類のエアタイム合計 ÷ 観測時間
  観測時間 = そのファイルの最初と最後のフレームの時刻差（秒）
  """
  duration = df["time"].max() - df["time"].min()

  table = df.groupby(key).agg(
    frames=("airtime", "size"),                         # フレーム数
    missing=("airtime", lambda x: int(x.isna().sum())), # エアタイムを計算できなかった数
    airtime_us=("airtime", "sum"),                      # エアタイム合計（マイクロ秒）
  ).reset_index()

  table["airtime_s"] = table["airtime_us"] / 1e6  # 秒に直す
  # 観測時間が0（フレームが1つだけ等）なら、占有率は出せないので空欄にする
  table["occupancy"] = table["airtime_s"] / duration if duration > 0 else float("nan")
  table.insert(0, "file", df["file"].iloc[0])  # 先頭にファイル名の列を入れる
  table.insert(1, "duration_s", duration)      # 観測時間の列を入れる
  return table


# ============================================================
# コマンドラインからの実行
# ============================================================

def parse_args():
  """コマンドラインで指定されたフォルダと出力先を受け取る"""
  parser = argparse.ArgumentParser()
  # 必須の引数。python ana.py フォルダ名 の「フォルダ名」にあたる
  parser.add_argument("input_dir", help="キャプチャファイルが入っているフォルダ")
  # 任意の引数。-o フォルダ名 で指定する。省略すると "out" になる
  parser.add_argument("-o", "--output", default="out", help="CSVの保存先フォルダ（既定: out）")
  # 任意の引数。機器対応表（列: mac, name）。省略すると device 列はすべて unknown
  parser.add_argument("--devices", help="MACアドレスと機器名の対応表CSV（列: mac, name）")
  return parser.parse_args()


def main():
  # 1. 入力フォルダ、出力先、機器対応表を準備する
  args = parse_args()
  input_dir = Path(args.input_dir)
  output_dir = Path(args.output)
  output_dir.mkdir(parents=True, exist_ok=True)  # 出力先が無ければ作る（あってもエラーにしない）
  devices = load_devices(args.devices)

  # 2. フォルダ内のキャプチャファイル（.pcapng と .pcap）を名前順に集める
  files = sorted(list(input_dir.glob("*.pcapng")) + list(input_dir.glob("*.pcap")))
  if not files:
    print("キャプチャファイルが見つかりません:", input_dir)
    return

  # 3. ファイルごとに解析・集計し、CSVに保存する
  frames = []                                  # 各ファイルの表（あとで all.csv にする）
  summaries = {key: [] for key in GROUP_KEYS}  # 切り口ごとの集計表をためる
  for path in files:
    print("解析中:", path.name)
    df = analyze_file(path, devices)
    if df.empty:
      print("  Wi-Fiフレームがありません。飛ばします")
      continue
    df.to_csv(output_dir / (path.stem + ".csv"), index=False)
    report_missing(df)
    # 集計はファイルごとに行う（同じフレームを別のファイルで二重に数えないため）
    for key in GROUP_KEYS:
      summaries[key].append(summarize(df, key))
    frames.append(df)

  # 全ファイルが空だった場合は、ここで終わる
  if not frames:
    print("解析できるファイルがありませんでした")
    return

  # 4. 全フレームの表（確認用。複数ファイルの合計を出す用途には使わない）
  pd.concat(frames, ignore_index=True).to_csv(output_dir / "all.csv", index=False)

  # 5. 切り口ごとに、全ファイル分の集計表を1つのCSVにまとめる
  for key in GROUP_KEYS:
    pd.concat(summaries[key], ignore_index=True).to_csv(output_dir / f"summary_{key}.csv", index=False)

  print("保存しました:", output_dir)


# このファイルを直接実行した時だけ main() を動かす（他のファイルからimportされた時は動かさない）
if __name__ == "__main__":
  main()
