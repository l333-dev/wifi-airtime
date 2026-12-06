"""無線LANキャプチャ(pcap/pcapng)から、フレームごとのエアタイムを計算して集計する。

特定の実験や機器構成に依存しない、汎用の解析ツールとして作っている。
実験ごとの比較や作図は、このプログラムが出したCSVを読む別のスクリプトで行う（experiments/ を参照）。

使い方:
  python ana.py キャプチャのフォルダ [-o 出力フォルダ] [--devices 機器対応表.csv]
                [--group-by 列名,列名,...] [--no-all]

出力（すべて出力フォルダに保存）:
  <ファイル名>.csv        1フレーム1行の表（ファイルごと）
  all.csv                 全ファイルの表を縦につないだもの（集計には使わない。--no-all で作らない）
  summary_<列名>.csv      ファイル×切り口ごとの占有時間・占有率。切り口は --group-by で選ぶ
                          既定: type, cast（宛先の種類）, device（送信元の機器）, retry, proto（プロトコル）
  beacon_capture.csv      ファイル×Beacon送信元ごとの取得率（取りこぼしの推定）

エアタイムを計算できる方式:
  CCK/DSSS、OFDM（802.11a/g）、HT（802.11n、MCS 0〜31）。RadioTapヘッダ付きのキャプチャが必要。
  VHT（11ac）、HE（11ax）、RadioTap以外の形式（PPIなど）は計算できず、件数と内訳を表示して集計から外す。

エアタイムの定義:
  フレーム1つの送信時間（プリアンブル＋ヘッダ＋データ）だけを数える。
  SIFS/DIFS/バックオフなど、フレームの間の待ち時間は含まない。
  モニターが取りこぼしたフレームは数えられないので、値は下限の推定値になる。
"""

import argparse  # コマンドライン引数（python ana.py の後ろに書く指定）を扱う標準ライブラリ
import math  # 切り上げ(math.ceil)に使う標準ライブラリ
from pathlib import Path  # フォルダやファイルのパスを扱う標準ライブラリ

import pandas as pd  # 表（DataFrame）を扱うライブラリ。集計やCSV保存に使う
from scapy.all import PcapReader, Dot11, Dot11Beacon, RadioTap  # PcapReader: pcapを1パケットずつ読む / Dot11: Wi-Fiフレーム / Dot11Beacon: Beaconの本体 / RadioTap: 電波情報
from scapy.all import ARP, EAPOL, ICMP, IP, IPv6, TCP, UDP  # データフレームの中身（プロトコル）の判定に使う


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

# 集計の切り口の既定値。--group-by で変えられる。列名ごとに summary_<列名>.csv ができる
DEFAULT_GROUP_KEYS = ["type", "cast", "device", "retry", "proto"]

# 1TU（Time Unit）の長さ（秒）。Beaconの送信間隔は TU 単位でBeaconの中に書かれている
TU_S = 1024e-6

# シーケンス番号は 0〜4095 で一周する（12ビット）
SEQ_MODULO = 4096

# よく出るUDPのポート番号と、その名前（proto列に使う）。足したければここに書く
UDP_PORT_NAMES = {
  5353: "mDNS",    # マルチキャストDNS（avahi）。宛先 224.0.0.251
  67: "DHCP", 68: "DHCP",
  5355: "LLMNR",
  1900: "SSDP",
  137: "NetBIOS", 138: "NetBIOS",
  123: "NTP",
  53: "DNS",
}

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


def destination_address(d):
  """本当の宛先（DA: Destination Address）を返す

  データフレームでは、addr1 は「この区間の受信者」で、本当の宛先とは限らない。
  ToDS / FromDS ビットで、どのアドレス欄が DA かが決まる:
    ToDS=0          → DA = addr1（AP→STA、または直接通信）
    ToDS=1, FromDS=0 → DA = addr3（STA→AP。addr1 は AP）
    ToDS=1, FromDS=1 → DA = addr3（WDS/メッシュなどの4アドレス形式）
  管理・制御フレームは addr1 が宛先。
  """
  if d.type == 2 and d.FCfield.to_DS:
    return d.addr3
  return d.addr1


def classify_proto(p, d):
  """フレームの中身のプロトコルを、短い名前で返す（例: ARP、mDNS、TCP）"""
  if d.type == 0:
    return "mgmt"      # 管理フレーム（Beacon など）
  if d.type == 1:
    return "ctrl"      # 制御フレーム（ACK など）
  # ここからデータフレーム
  if d.subtype in (4, 12):
    return "null"      # Null / QoS Null（中身なし。省電力の通知などに使う）
  if d.FCfield.protected:
    return "encrypted" # 暗号化されていて中身が見えない
  if p.haslayer(ARP):
    return "ARP"
  if p.haslayer(EAPOL):
    return "EAPOL"
  if p.haslayer(UDP):
    u = p[UDP]
    # 送信元か宛先のポートが表にあれば、その名前を使う
    for port in (u.dport, u.sport):
      if port in UDP_PORT_NAMES:
        return UDP_PORT_NAMES[port]
    return "UDP_other"
  if p.haslayer(TCP):
    return "TCP"
  if p.haslayer(ICMP):
    return "ICMP"
  if p.haslayer(IPv6):
    return "IPv6_other"
  if p.haslayer(IP):
    if p[IP].proto == 2:
      return "IGMP"    # マルチキャストグループへの参加の通知（IPのプロトコル番号2）
    return "IPv4_other"
  return "other"


def ip_destination(p):
  """IPの宛先アドレスを返す（IPでなければ None）"""
  if p.haslayer(IP):
    return p[IP].dst
  if p.haslayer(IPv6):
    return p[IPv6].dst
  return None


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

      # caplen: ファイルに保存された長さ。wirelen: 実際に受信した元の長さ
      # tshark -s 256 などで先頭だけ保存すると caplen < wirelen になる。エアタイムには元の長さを使う
      caplen = len(p)
      wirelen = p.wirelen if p.wirelen is not None else caplen

      # 802.11フレームの長さ = 元の長さ - RadioTapヘッダ
      frame_len = wirelen - r.get("len", 0)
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

      # 本当の宛先（DA）。cast はこれで判定する。addr1（この区間の受信者）での判定は rx_cast に残す
      da = destination_address(d)

      # シーケンス番号。SC（16ビット）の上位12ビット。制御フレーム（ACKなど）には無い
      sc = getattr(d, "SC", None)
      seq = sc >> 4 if sc is not None else None

      # Beaconなら、Beaconに書かれた送信間隔（TU）。Beacon以外は None
      beacon_int = p[Dot11Beacon].beacon_interval if p.haslayer(Dot11Beacon) else None

      rows.append({
        "file": path.name,      # どのファイル由来か
        "time": float(p.time),  # 受信時刻（UNIX時刻・秒）。複数の機器をまたぐ時間比較にはこれを使う
        "len": len(p),          # パケット全体の長さ（バイト）。RadioTapヘッダを含む
        "caplen": caplen,       # ファイルに保存された長さ（RadioTap込み）
        "wirelen": wirelen,     # 実際に受信した元の長さ（RadioTap込み）。caplenより大きければ切り詰められている
        "frame_len": frame_len, # 送信された802.11フレームの長さ（FCS込み）。wirelen から計算
        "fcs_added": fcs_added, # Trueなら、FCSの4バイトを計算で足した
        "bad_fcs": bad_fcs,     # Trueなら、受信時にFCSが合わなかった（壊れたフレーム）
        "type": d.type,         # 種別: 0=管理, 1=制御, 2=データ
        "subtype": d.subtype,   # サブ種別（例: 管理の8=Beacon）
        "retry": bool(d.FCfield.retry),  # 再送フレームなら True（Frame Control の Retry ビット）
        "to_ds": bool(d.FCfield.to_DS),     # True: STA→AP 方向（Distribution System へ）
        "from_ds": bool(d.FCfield.from_DS), # True: AP→STA 方向（Distribution System から）
        "pm": bool(d.FCfield.pw_mgt),       # True: 送信元がこの後スリープに入る（省電力の通知）
        "seq": seq,             # シーケンス番号（0〜4095）。取りこぼしの推定に使う
        "beacon_int_tu": beacon_int,  # Beaconの送信間隔（TU。1TU=1.024ミリ秒）。Beacon以外は None
        "src": d.addr2,        # 送信元MACアドレス（ACKなど制御フレームではNoneのことがある）
        "dst": d.addr1,         # この区間の受信者のMACアドレス（addr1）
        "da": da,               # 本当の宛先のMACアドレス（DA）
        "cast": classify_cast(da),               # 本当の宛先で判定: broadcast / multicast / unicast
        "rx_cast": classify_cast(d.addr1),       # この区間の受信者(addr1)で判定（以前の cast と同じ）
        "proto": classify_proto(p, d),           # 中身のプロトコル（ARP、mDNS、TCP など）
        "ip_dst": ip_destination(p),             # IPの宛先アドレス（IPでなければ None）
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


def beacon_capture(df):
  """Beaconの送信元ごとに、モニターの取得率（取りこぼしの少なさ）を推定する

  方法1（シーケンス番号）: 送信元のBeaconの番号は1ずつ増える。番号の飛びの分だけ取りこぼしたとみなす。
    再送などで同じ番号が続いたものは1件として数える。番号は 0〜4095 で一周する。
    取得率 = 受信できた番号の数 ÷（受信できた番号の数 + 取りこぼし件数）
  方法2（送信間隔）: 最初と最後のBeaconの時刻差 ÷ Beacon間隔 + 1 を、送られたはずの件数とする。
    Beacon間隔は、その送信元のBeaconに書かれた値（beacon_int_tu）の最頻値を使う。
    方法1と大きく食い違う時は、番号の付け方が想定と違う（ドライバの仕様など）可能性がある。
  """
  beacons = df[(df["type"] == 0) & (df["subtype"] == 8) & df["seq"].notna()]
  rows = []
  for src, g in beacons.groupby("src"):
    g = g.sort_values("time")
    seqs = g["seq"].astype(int)
    # 直前と同じ番号（再送や重複受信）は1件にまとめる
    unique = seqs[seqs != seqs.shift()]
    # 隣り合う番号の差。0〜4095 の一周をまたいでも正しく出るよう、4096 で割った余りを取る
    steps = unique.diff().dropna() % SEQ_MODULO
    lost = int((steps - 1).clip(lower=0).sum())  # 差が1なら取りこぼし0、差が3なら2件
    received = len(unique)

    # Beaconに書かれた送信間隔（TU）。送信元ごとに、いちばん多い値を使う
    intervals = g["beacon_int_tu"].dropna()
    interval_tu = int(intervals.mode().iloc[0]) if not intervals.empty else None
    span = g["time"].iloc[-1] - g["time"].iloc[0]
    if interval_tu:
      expected = round(span / (interval_tu * TU_S)) + 1
    else:
      expected = None  # 間隔が読めなければ、方法2は出さない

    rows.append({
      "file": df["file"].iloc[0],
      "src": src,
      "device": g["device"].iloc[0],
      "beacon_int_tu": interval_tu,          # Beaconに書かれた送信間隔（TU）
      "beacons": len(g),                     # 受信したBeaconの件数（重複込み）
      "unique_seq": received,                # 重複を除いた件数
      "lost_by_seq": lost,                   # 番号の飛びから推定した取りこぼし件数
      "rate_by_seq": received / (received + lost) if received + lost else float("nan"),
      "expected_by_interval": expected,      # 送信間隔から見た、送られたはずの件数
      "rate_by_interval": received / expected if expected else float("nan"),
    })
  return pd.DataFrame(rows)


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
  # 任意の引数。集計の切り口をカンマ区切りで指定する。例: --group-by type,cast,subtype
  parser.add_argument("--group-by", default=",".join(DEFAULT_GROUP_KEYS),
                      help=f"集計の切り口（フレームの表の列名、カンマ区切り。既定: {','.join(DEFAULT_GROUP_KEYS)}）")
  # 任意の指定。付けると all.csv（全ファイルの表をつないだもの）を作らない。大きなキャプチャ向け
  parser.add_argument("--no-all", action="store_true", help="all.csv を作らない")
  return parser.parse_args()


def main():
  # 1. 入力フォルダ、出力先、機器対応表を準備する
  args = parse_args()
  input_dir = Path(args.input_dir)
  output_dir = Path(args.output)
  output_dir.mkdir(parents=True, exist_ok=True)  # 出力先が無ければ作る（あってもエラーにしない）
  devices = load_devices(args.devices)
  # 集計の切り口のリスト。空白を除き、空の項目は無視する
  group_keys = [k.strip() for k in args.group_by.split(",") if k.strip()]

  # 2. フォルダ内のキャプチャファイル（.pcapng と .pcap）を名前順に集める
  files = sorted(list(input_dir.glob("*.pcapng")) + list(input_dir.glob("*.pcap")))
  if not files:
    print("キャプチャファイルが見つかりません:", input_dir)
    return

  # 3. ファイルごとに解析・集計し、CSVに保存する
  frames = []                                  # 各ファイルの表（あとで all.csv にする。--no-all なら使わない）
  summaries = {key: [] for key in group_keys}  # 切り口ごとの集計表をためる
  captures = []                                # Beacon取得率の表をためる
  analyzed = 0                                 # 解析できたファイルの数
  for path in files:
    print("解析中:", path.name)
    df = analyze_file(path, devices)
    if df.empty:
      print("  Wi-Fiフレームがありません。飛ばします")
      continue
    # 指定された切り口が表に無い列なら、ここで止める（列名の打ち間違いなど）
    unknown = [k for k in group_keys if k not in df.columns]
    if unknown:
      print("集計の切り口に、表に無い列名があります:", ", ".join(unknown))
      print("使える列名:", ", ".join(df.columns))
      return
    analyzed += 1
    df.to_csv(output_dir / (path.stem + ".csv"), index=False)
    report_missing(df)
    # 保存長が元の長さより短いフレーム（tshark -s などで切り詰められたもの）の件数
    truncated = int((df["caplen"] < df["wirelen"]).sum())
    if truncated:
      print(f"  切り詰められたフレーム: {truncated}件（エアタイムは元の長さで計算しています）")
    # WDS/メッシュなどの4アドレス形式（ToDS=1 かつ FromDS=1）は、通常のAP構成では少ないので件数を表示する
    wds = int((df["to_ds"] & df["from_ds"]).sum())
    if wds:
      print(f"  WDS（ToDS=1, FromDS=1）のフレーム: {wds}件")
    captures.append(beacon_capture(df))
    # 集計はファイルごとに行う（同じフレームを別のファイルで二重に数えないため）
    for key in group_keys:
      summaries[key].append(summarize(df, key))
    if not args.no_all:
      frames.append(df)  # all.csv を作る時だけ、表をメモリに残す

  # 全ファイルが空だった場合は、ここで終わる
  if analyzed == 0:
    print("解析できるファイルがありませんでした")
    return

  # 4. 全フレームの表（確認用。複数ファイルの合計を出す用途には使わない）
  if not args.no_all:
    pd.concat(frames, ignore_index=True).to_csv(output_dir / "all.csv", index=False)

  # 5. 切り口ごとに、全ファイル分の集計表を1つのCSVにまとめる
  for key in group_keys:
    pd.concat(summaries[key], ignore_index=True).to_csv(output_dir / f"summary_{key}.csv", index=False)

  # 6. Beaconの取得率（ファイル×送信元）
  pd.concat(captures, ignore_index=True).to_csv(output_dir / "beacon_capture.csv", index=False)

  print("保存しました:", output_dir)


# このファイルを直接実行した時だけ main() を動かす（他のファイルからimportされた時は動かさない）
if __name__ == "__main__":
  main()
