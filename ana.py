"""無線LANキャプチャ(pcap/pcapng)から、フレームごとのエアタイムを計算して集計する。

特定の実験や機器構成に依存しない、汎用の解析ツールとして作っている。
実験ごとの比較や作図は、このプログラムが出したCSVを読む別のスクリプトで行う（experiments/ を参照）。

使い方:
  python ana.py キャプチャのフォルダ [-o 出力フォルダ] [--devices 機器対応表.csv]
                [--group-by 列名,列名,...] [--no-all] [--resp-gap 秒]

出力（すべて出力フォルダに保存）:
  <ファイル名>.csv        1フレーム1行の表（ファイルごと）
  all.csv                 全ファイルの表を縦につないだもの（集計には使わない。--no-all で作らない）
  summary_<列名>.csv      ファイル×切り口ごとの占有時間・占有率。切り口は --group-by で選ぶ
                          既定: type, cast（宛先の種類）, device（送信元の機器）, retry, retry_or_retx（再送）,
                                proto（プロトコル）
  beacon_capture.csv      ファイル×Beacon送信元ごとの取得率（取りこぼしの推定）

エアタイムを計算できる方式:
  CCK/DSSS、OFDM（802.11a/g）、HT（802.11n、MCS 0〜31）。RadioTapヘッダ付きのキャプチャが必要。
  VHT（11ac）、HE（11ax）、RadioTap以外の形式（PPIなど）は計算できず、件数と内訳を表示して集計から外す。

エアタイムの定義:
  フレーム1つの送信時間（プリアンブル＋ヘッダ＋データ）だけを数える。
  SIFS/DIFS/バックオフなど、フレームの間の待ち時間は含まない。
  モニターが取りこぼしたフレームは数えられないので、値は下限の推定値になる。

  A-MPDU は、1行ごとの airtime 列とは別に、まとまりを1回の送信として計算した airtime_ampdu 列も出す（group_ampdu）。
  A-MPDU の判定は、モニターのドライバ（rtl8xxxu）が2個目以降のサブフレームの RSSI を 0 にする性質に頼っている。
  記録されなかった応答フレーム（Block Ack、ACK）の推定値は airtime_resp_est 列に出す（合計には足さない）。

送信元（tx 列、device 列）:
  ACK と CTS には送信元アドレス（addr2）が無いので、直前のフレームから送信元を推定する（infer_tx）。
  device 列は src ではなく tx から引く。推定できなかった ACK は device が "no_src" になる。

再送（retry 列、retx 列）:
  retry は Retry ビットのまま。retx はシーケンス番号から見た再送（mark_retx）。
"""

import argparse  # コマンドライン引数（python ana.py の後ろに書く指定）を扱う標準ライブラリ
import math  # 切り上げ(math.ceil)に使う標準ライブラリ
from pathlib import Path  # フォルダやファイルのパスを扱う標準ライブラリ

import pandas as pd  # 表（DataFrame）を扱うライブラリ。集計やCSV保存に使う
from scapy.all import PcapReader, Dot11, Dot11Beacon, Dot11QoS, RadioTap  # Dot11QoS: QoS Control 欄（TID）/ PcapReader: pcapを1パケットずつ読む / Dot11: Wi-Fiフレーム / Dot11Beacon: Beaconの本体 / RadioTap: 電波情報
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
# retry は Retry ビットだけ、retry_or_retx は Retry ビットか retx（シーケンス番号から見た再送）。
# Retry ビットを立てずに再送する機器（この研究の AP）があるので、再送の量は retry_or_retx で見る
DEFAULT_GROUP_KEYS = ["type", "cast", "device", "retry", "retry_or_retx", "proto"]

# 1TU（Time Unit）の長さ（秒）。Beaconの送信間隔は TU 単位でBeaconの中に書かれている
TU_S = 1024e-6

# シーケンス番号は 0〜4095 で一周する（12ビット）
SEQ_MODULO = 4096

# 制御フレーム（type 1）のサブ種別の番号
SUBTYPE_RTS = 11  # RTS: 送信の予約を頼む
SUBTYPE_CTS = 12  # CTS: 予約に応える（または自分で予約する CTS-to-self）
SUBTYPE_ACK = 13  # ACK: ユニキャストを受け取ったことを返す
SUBTYPE_BA = 9    # Block Ack: A-MPDU を受け取ったことを、まとめて返す

# 応答フレームの長さ（バイト、FCS込み）。airtime_resp_est（estimate_response）に使う
ACK_LEN = 14  # Frame Control(2) + Duration(2) + RA(6) + FCS(4)
BA_LEN = 32   # 上の14 + TA(6) + BA Control(2) + 開始シーケンス番号(2) + ビットマップ(8)。Compressed Block Ack

# 応答のレートが記録から決められない時に使う、規格の必須レート（Mbps）。
# 応答は「応答を求めたフレームの速度以下で、いちばん速い必須レート」で送る（同じ変調方式の中で選ぶ）
MANDATORY_CCK = [1.0, 2.0, 5.5, 11.0]
MANDATORY_OFDM = [6.0, 12.0, 24.0]

# retx 列（シーケンス番号から見た再送）で、同じ TA・RA・シーケンス番号のフレームを探す範囲（秒）
# retry ビットを立てずに再送する機器があるため、ビットとは別に判定する（mark_retx を参照）
RETX_WINDOW_S = 1.0

# ACK/CTS の送信元を推定する時に、直前のフレームとの時刻差がこれ（秒）未満なら「応答」とみなす
# 本来の間隔は SIFS（10マイクロ秒）だが、受信時刻の記録は粗いことがあるので余裕を持たせる。--resp-gap で変えられる
DEFAULT_RESP_GAP = 0.002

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

# A-MPDU（複数のフレームを1回の送信にまとめたもの）の推定に使う値。group_ampdu を参照
AMPDU_DELIMITER = 4     # サブフレームの先頭に付くデリミタの長さ（バイト）
AMPDU_ALIGN = 4         # サブフレームは4バイト境界までパディングする（最後のサブフレームを除く）
AMPDU_SEQ_WINDOW = 64   # 1つの A-MPDU に入るシーケンス番号の範囲（Block Ack のウィンドウ）
# 2個目以降のサブフレームの TSFT は、1つ前のサブフレームの TSFT ＋ その送信時間 になる。
# その「ずれ」の許容幅（マイクロ秒）。file_ch1_25 で、直前と同じ TA・RA・MCS の RSSI=0 の 71,961 行では、
# ずれは ±6µs 以内が 68,399 行（95.05%）、±12µs 以内が 71,800 行、12〜16µs が 68 行（すべて MCS 0・1538 バイトで
# -12.31µs）、16µs を超えるのが 93 行（最小 18.71µs。間のサブフレームの取りこぼし）だった。
# 続きとみなせる行の最大（12.31µs）と取りこぼし（18.71µs 以上）の間にある 16µs（HT の4シンボル分）にする
AMPDU_TSFT_TOL_US = 16

# 受信信号強度（rssi）が 0 の行は、実際の値ではなく「記録されていない」とみなす。
# このモニターでは、A-MPDU の2個目以降のサブフレームの rssi が 0 になる（0 dBm の受信は現実的に起きない）
RSSI_MISSING = 0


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


def ht_bits_per_symbol(mcs, bw40):
  """HT の1シンボルで運べるデータビット数。MCS 0〜31 以外なら None"""
  if mcs is None or not 0 <= mcs <= 31:
    return None
  streams = mcs // 8 + 1  # 空間ストリーム数。0〜7 は1ストリーム、8〜15 は2ストリーム…
  table = HT_BITS_40MHZ if bw40 else HT_BITS_20MHZ
  return table[mcs % 8] * streams


def airtime_ht(frame_len, mcs, bw40, short_gi, freq):
  """HT-mixed（802.11n）の送信時間。MCS 0〜31 に対応。範囲外なら None

  mcs: MCS番号。0〜7 は1ストリーム、8〜15 は2ストリーム…
  bw40: Trueなら40MHz幅、Falseなら20MHz幅
  short_gi: Trueならショートガードインターバル（1シンボル3.6マイクロ秒）
  freq: 周波数（MHz）。信号拡張を足すかどうかの判定に使う
  frame_len: 1フレームなら MPDU の長さ。A-MPDU なら PSDU 全体の長さ（group_ampdu を参照）

  まだ補正していない点（HTユニキャストが実際に取れてから対応する）:
    - LDPC（fec列が1）のフレームは TAIL(6ビット) が無いが、ここでは足している
    - STBC（stbc列が1以上）のフレームはシンボル数を偶数に切り上げるが、ここではしていない
  """
  bits_per_symbol = ht_bits_per_symbol(mcs, bw40)
  if bits_per_symbol is None:
    return None
  streams = mcs // 8 + 1  # 空間ストリーム数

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

  対応表なし → "unknown"、送信元が分からないフレーム（推定できなかったACKなど）→ "no_src"、
  対応表に無いアドレス → "external"（自分の機器以外の電波）
  """
  if devices is None:
    return "unknown"
  # 表の空欄は None ではなく NaN（数値）になることがあるので、文字列かどうかで判定する
  if not isinstance(src, str):
    return "no_src"
  return devices.get(src.lower(), "external")


def infer_tx(df, max_gap=DEFAULT_RESP_GAP):
  """ACK と CTS の送信元を推定し、tx 列（送信元）と tx_inferred 列を足した表を返す

  ACK と CTS には送信元アドレス（addr2）が無い。そこで、直前のフレームとの関係から送信元を決める。
    データ → ACK: ACK を送るのはデータの受信者。直前のフレームの src が ACK の dst と同じなら、
                  送信元 = 直前のフレームの dst
    RTS → CTS:    CTS を送るのは RTS の受信者。直前の RTS の src が CTS の dst と同じなら、
                  送信元 = 直前の RTS の dst
    CTS-to-self:  直前に一致する RTS が無い CTS は、自分あての CTS とみなし、送信元 = dst
  どれにも当てはまらない ACK の送信元は不明（空）にする。
  「直前」とみなすのは、時刻差が max_gap 秒未満のものだけ。
  直前のフレームの dst がユニキャストでない時は、応答ではないので推定しない
  （ブロードキャストやマルチキャストには ACK も CTS も返らないため）。

  ACK/CTS 以外の行は、tx = src、tx_inferred = False になる。
  表は時刻順に並べ直して返す（同じ時刻の行は元の順番のまま）。
  """
  # 時刻順に並べる。kind="stable" で、同じ時刻の行の順番を変えない
  df = df.sort_values("time", kind="stable").reset_index(drop=True)
  if df.empty:
    df["tx"] = df["src"]
    df["tx_inferred"] = pd.Series(dtype=bool)
    return df

  # 1行前（直前のフレーム）の値。shift() で1行ずつ下にずらす
  prev_src = df["src"].shift()
  prev_dst = df["dst"].shift()
  prev_is_rts = (df["type"].shift() == 1) & (df["subtype"].shift() == SUBTYPE_RTS)
  gap = df["time"] - df["time"].shift()  # 直前のフレームとの時刻差（秒）。先頭の行は NaN

  is_ack = (df["type"] == 1) & (df["subtype"] == SUBTYPE_ACK)
  is_cts = (df["type"] == 1) & (df["subtype"] == SUBTYPE_CTS)

  # 直前のフレームの宛先がユニキャストか（空欄なら False）
  prev_unicast = prev_dst.map(lambda a: isinstance(a, str) and classify_cast(a) == "unicast")

  # 「直前のフレームの送信元 = この応答の宛先」かつ、時刻差が max_gap 未満
  # 空欄どうし（NaN と NaN）を同じとみなさないよう、dst が空でないことも確かめる
  match = df["dst"].notna() & (prev_src == df["dst"]) & (gap < max_gap) & prev_unicast

  ack_ok = is_ack & match                    # データなど → ACK
  cts_ok = is_cts & match & prev_is_rts      # RTS → CTS
  cts_self = is_cts & ~cts_ok & df["dst"].notna()  # CTS-to-self

  # tx 列を作る。ACK/CTS はいったん空にしてから、推定できたものだけ埋める
  tx = df["src"].where(~(is_ack | is_cts), None)
  tx = tx.mask(ack_ok | cts_ok, prev_dst)  # 応答を送ったのは、直前のフレームの受信者
  tx = tx.mask(cts_self, df["dst"])         # CTS-to-self は、宛先が自分自身

  # src 列のすぐ後ろに tx と tx_inferred を入れる
  pos = df.columns.get_loc("src") + 1
  df.insert(pos, "tx", tx)
  df.insert(pos + 1, "tx_inferred", ack_ok | cts_ok | cts_self)
  return df


def unwrap_seq(seq):
  """0〜4095 で一周するシーケンス番号を、一周をまたいでも増え続ける通し番号に直す

  直前の番号との差を -2048〜2047 の範囲で解釈して足していく。
  4095 → 0 は +1（一周した）、10 → 8 は -2（再送などで少し戻った）とみなす。
  seq: 1つの送信の流れ（TA→RA）の番号を時刻順に並べたもの
  """
  step = seq.diff().fillna(0)
  step = (step + SEQ_MODULO // 2) % SEQ_MODULO - SEQ_MODULO // 2  # -2048〜2047 に直す
  return seq.iloc[0] + step.cumsum() if len(seq) else seq


def mark_retx(df, window=RETX_WINDOW_S):
  """シーケンス番号から再送を見つけ、retx 列を retry 列のすぐ後ろに足す

  retx = True: 同じ TA（src）・RA（dst）・シーケンス番号のフレームが、直前 window 秒以内にある。
  retx の後ろに retry_or_retx 列（retry か retx のどちらかが True）も足す。再送を漏れなく数える時に使う。
  シーケンス番号は QoS の TID ごとに別に数えられる（IEEE 802.11-2020 10.3.2.14）ので、
  QoS のフレームは TID ごと、QoS でないフレーム（管理、非 QoS Data）は TID の無い1つの流れとして比べる。
  tid 列が無い表では、TID を区別しない。
  retry 列（Frame Control の Retry ビット）とは別の判定。retry ビットを立てずに、
  同じシーケンス番号を（MCS を下げるなどして）送り直す機器があるため。
  番号の一周（4096）は unwrap_seq で通し番号に直してから比べるので、
  一周して同じ番号に戻っただけのフレームを再送とみなさない。
  シーケンス番号か送信元の無いフレーム（ACK/CTS など）は False。
  df は時刻順に並んでいること（infer_tx の後に呼ぶ）。
  """
  retx = pd.Series(False, index=df.index)
  has = df["seq"].notna() & df["src"].notna() & df["dst"].notna()
  # TID が空欄（QoS でない）のフレームは -1 という1つの流れにまとめる
  tid = df["tid"].fillna(-1) if "tid" in df.columns else pd.Series(-1, index=df.index)
  for _, g in df[has].groupby([df["src"], df["dst"], tid], sort=False):
    useq = unwrap_seq(g["seq"].astype(float))
    # 同じ通し番号のうち、1つ前に出た時刻
    prev_time = g["time"].groupby(useq).shift()
    retx.loc[g.index] = (g["time"] - prev_time) <= window
  df.insert(df.columns.get_loc("retry") + 1, "retx", retx)
  df.insert(df.columns.get_loc("retx") + 1, "retry_or_retx", df["retry"].astype(bool) | retx)
  return df


def ampdu_subframe_len(frame_len, last):
  """A-MPDU のサブフレーム1つの長さ（バイト）= デリミタ(4) + MPDU + 4バイト境界までのパディング

  最後のサブフレームはパディングしない（HT の A-MPDU の決まり。最大3バイトの差）。
  """
  n = AMPDU_DELIMITER + frame_len
  if not last:
    n += (-n) % AMPDU_ALIGN
  return n


def group_ampdu(df, tol=AMPDU_TSFT_TOL_US):
  """A-MPDU のまとまりを推定し、ampdu_id、ampdu_pos、airtime_ampdu の列を足す

  A-MPDU は、複数のフレーム（サブフレーム）を1回の送信にまとめたもの。プリアンブルは1回しか付かないが、
  モニターはサブフレームを1行ずつ記録するので、airtime 列（1行ごとに計算）ではプリアンブルを重ねて数えてしまう。

  1つ前の行と同じ A-MPDU の続き（2個目以降のサブフレーム）とみなす条件（すべて満たす）:
    - どちらも HT のフレーム
    - この行の rssi が 0（このモニターでは、2個目以降のサブフレームの rssi が 0 になる）
    - 送信元(TA)・宛先(RA)・MCS・帯域幅・GI が同じ
    - シーケンス番号の差が 1〜63（Block Ack の再送で番号が飛ぶことがあるので、連続とは限らない）
    - TSFT の差が、1つ前のサブフレームの送信時間と tol マイクロ秒以内で一致する
      （サブフレームの TSFT は、そのサブフレームが始まった時刻を指すため）
  先頭のサブフレームは、ふつうは rssi が記録されている行になる。ただし先頭（や途中）のサブフレームを
  モニターが取りこぼすと、rssi が 0 の行から新しいまとまりが始まる（ampdu_pos = 1 でも rssi が 0）。
  残った rssi = 0 の行が1行だけなら、まとまりにならず単独のフレームとして扱う。
  TSFT が 32 ビットで一周する所や、TSFT の系列が入れ替わる所は、ずれが大きくなるので、そこでまとまりが切れる。
  rssi が全部のサブフレームに記録されるモニターでは、まとまりは見つからない（airtime_ampdu = airtime になる）。

  足す列:
    ampdu_id:      A-MPDU の番号（ファイル内で1から）。まとまっていないフレームは空欄
    ampdu_pos:     A-MPDU の中での順番（先頭が1）。まとまっていないフレームは空欄
    airtime_ampdu: A-MPDU を1回の送信として計算したエアタイム（マイクロ秒）を、
                   各サブフレームの長さの割合で分けたもの。まとまりの合計は1回の送信時間に一致する。
                   まとまっていないフレームは airtime と同じ
  df は時刻順に並んでいること（infer_tx の後に呼ぶ）。
  """
  ht = df["mcs"].notna() & df["src"].notna() & df["mac_ts"].notna()
  prev = df.shift()
  prev_ht = ht.shift(fill_value=False)

  # 1つ前のサブフレームの送信時間（マイクロ秒）。最後ではないので、パディングまで含む
  prev_bits = [ht_bits_per_symbol(int(m), bool(b)) if prev_ok else None
               for m, b, prev_ok in zip(prev["mcs"], prev["bw40"], prev_ht)]
  prev_bits = pd.Series(prev_bits, index=df.index, dtype=float)
  sym_us = prev["short_gi"].eq(True).map({True: 3.6, False: 4.0})  # 1シンボルの時間（ショートGIは3.6）
  prev_sub = AMPDU_DELIMITER + prev["frame_len"]
  prev_sub = prev_sub + (-prev_sub) % AMPDU_ALIGN
  prev_us = prev_sub * 8 / prev_bits * sym_us

  same = pd.Series(True, index=df.index)
  for col in ["src", "dst", "mcs", "bw40", "short_gi"]:
    same &= df[col] == prev[col]
  seq_step = (df["seq"] - prev["seq"]) % SEQ_MODULO
  join = (ht & prev_ht & (df["rssi"] == RSSI_MISSING) & same
          & seq_step.between(1, AMPDU_SEQ_WINDOW - 1)
          & ((df["mac_ts"] - prev["mac_ts"] - prev_us).abs() <= tol))

  # まとまりの番号: 続きでない行から新しいまとまりが始まる。2行以上のまとまりだけを A-MPDU とする
  group = (~join).cumsum()
  size = group.map(group.value_counts())
  in_ampdu = size >= 2
  pos = group.groupby(group).cumcount() + 1

  df["airtime_ampdu"] = df["airtime"].astype(float)  # 割合で分けると小数になるので float にする
  df["ampdu_id"] = pd.Series(pd.NA, index=df.index, dtype="Int64")
  df["ampdu_pos"] = pd.Series(pd.NA, index=df.index, dtype="Int64")
  if not in_ampdu.any():
    return df
  df.loc[in_ampdu, "ampdu_id"] = pd.factorize(group[in_ampdu])[0] + 1
  df.loc[in_ampdu, "ampdu_pos"] = pos[in_ampdu]

  # A-MPDU 全体を1回の送信として計算し、サブフレームの長さの割合で分ける
  a = df[in_ampdu]
  sub = pd.Series([ampdu_subframe_len(n, p == s) for n, p, s in
                   zip(a["frame_len"], pos[in_ampdu], size[in_ampdu])], index=a.index)
  psdu = sub.groupby(group[in_ampdu]).transform("sum")
  first = a.groupby(group[in_ampdu]).head(1)  # MCS などはまとまりの中で同じなので、先頭の行から取る
  ppdu = {g: airtime_ht(int(psdu[i]), int(r["mcs"]), bool(r["bw40"]), bool(r["short_gi"]),
                        None if pd.isna(r["freq"]) else r["freq"])
          for i, g, (_, r) in zip(first.index, group[first.index], first.iterrows())}
  df.loc[in_ampdu, "airtime_ampdu"] = group[in_ampdu].map(ppdu) * sub / psdu
  return df


# ============================================================
# 1ファイルの解析と集計
# ============================================================

def analyze_file(path, devices, resp_gap=DEFAULT_RESP_GAP):
  """1つのキャプチャファイルを、1フレーム1行の表(DataFrame)にして返す

  resp_gap: ACK/CTS の送信元を推定する時の、直前のフレームとの時刻差の上限（秒）。infer_tx を参照
  """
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

      # QoS Data / QoS Null の TID（0〜15）。シーケンス番号は TID ごとに別に数えられる。QoS でなければ None
      tid = p[Dot11QoS].TID if p.haslayer(Dot11QoS) else None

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
        "tid": tid,             # QoS の TID（0〜15）。QoS でないフレームは空欄
        # Duration/ID 欄の値（そのまま）。多くのフレームでは NAV（この後、媒体を予約する時間、マイクロ秒）。
        # ただし PS-Poll（制御 subtype 10）では AID（アソシエーション番号）が入る。最上位ビットが1の値も時間ではない
        "duration_id": d.ID,
        "beacon_int_tu": beacon_int,  # Beaconの送信間隔（TU。1TU=1.024ミリ秒）。Beacon以外は None
        "src": d.addr2,        # 送信元MACアドレス（ACKなど制御フレームではNoneのことがある）
        "dst": d.addr1,         # この区間の受信者のMACアドレス（addr1）
        "da": da,               # 本当の宛先のMACアドレス（DA）
        "cast": classify_cast(da),               # 本当の宛先で判定: broadcast / multicast / unicast
        "rx_cast": classify_cast(d.addr1),       # この区間の受信者(addr1)で判定（以前の cast と同じ）
        "proto": classify_proto(p, d),           # 中身のプロトコル（ARP、mDNS、TCP など）
        "ip_dst": ip_destination(p),             # IPの宛先アドレス（IPでなければ None）
        "device": None,                          # 送信元の機器名。表を作った後、tx 列（推定込みの送信元）から引く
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

  df = pd.DataFrame(rows)
  if df.empty:
    return df
  # 時刻順に並べ、ACK/CTS の送信元を推定する（tx, tx_inferred 列ができる）
  df = infer_tx(df, resp_gap)
  # 送信元の機器名は、src ではなく tx（ACK/CTS は推定した送信元）から引く
  df["device"] = [device_name(t, devices) for t in df["tx"]]
  # シーケンス番号から再送を見つける（retx 列。retry ビットとは別）
  df = mark_retx(df)
  # A-MPDU のまとまりを推定し、まとまり単位のエアタイムを計算する（ampdu_id, ampdu_pos, airtime_ampdu 列）
  df = group_ampdu(df)
  # 記録されていない応答フレーム（Block Ack、ACK）のエアタイムを推定する（airtime_resp_est 列）
  df = estimate_response(df, resp_gap)
  return df


def phy_rate(mcs, bw40, short_gi, rate):
  """フレームの送信速度（Mbps）。HT は MCS から計算し、それ以外は rate 列の値。分からなければ NaN"""
  if pd.notna(mcs):
    bits = ht_bits_per_symbol(int(mcs), bool(bw40))
    if bits is None:
      return float("nan")
    # short_gi は True/False のほか、空欄（NaN）のことがある。NaN は bool() すると True になるので == で比べる
    sgi = short_gi == True  # noqa: E712
    return bits / (3.6 if sgi else 4.0)
  return float(rate) if pd.notna(rate) else float("nan")


def fallback_response_rate(data_rate):
  """記録から決められない時の応答のレート（Mbps）と、ショートプリアンブルかどうか

  CCK の速度（1/2/5.5/11）なら CCK の必須レート、それ以外（OFDM、HT）は OFDM の必須レートから、
  data_rate 以下でいちばん速いものを選ぶ。プリアンブルはロング（file_ch1_25 の応答はすべてロングだった）。
  """
  table = MANDATORY_CCK if data_rate in CCK_RATES else MANDATORY_OFDM
  usable = [r for r in table if r <= data_rate + 1e-9]
  return (usable[-1] if usable else table[0]), False


def response_rate_map(df, rates):
  """記録された応答（ACK/CTS）から、{(応答した機器, 応答を求めたフレームの速度): (レート, ショートプリアンブル)} を作る

  infer_tx で送信元を推定できた ACK と、RTS に応えた CTS が対象（CTS-to-self は応答ではないので除く）。
  応答を求めたフレームは、その直前の行。組み合わせごとに、いちばん多いレートを使う。
  応答のレートの決め方は機器によって違う（file_ch1_25 では、39Mbps の HT に対して AP は 36Mbps、Pi は 24Mbps で応えた）
  ので、機器ごとに分ける。
  """
  resp = ((df["type"] == 1) & df["subtype"].isin([SUBTYPE_ACK, SUBTYPE_CTS])
          & df["tx_inferred"].eq(True) & (df["tx"] != df["dst"]) & df["rate"].notna())
  prev_rate = rates.shift()
  t = pd.DataFrame({"by": df.loc[resp, "tx"], "data_rate": prev_rate[resp].round(1),
                    "rate": df.loc[resp, "rate"], "sp": df.loc[resp, "short_preamble"].eq(True)}).dropna()
  if t.empty:
    return {}
  mode = t.groupby(["by", "data_rate"])[["rate", "sp"]].agg(lambda s: s.mode().iloc[0])
  return {k: (float(v["rate"]), bool(v["sp"])) for k, v in mode.iterrows()}


def estimate_response(df, max_gap=DEFAULT_RESP_GAP):
  """記録されていない応答フレームのエアタイム（マイクロ秒）を推定し、airtime_resp_est 列を足す

  モニターは応答フレームを記録できないことがある（file_ch1_25 では Block Ack が0件、まとめずに送った
  ユニキャストのデータの ACK は 13.5% しか記録されていない）。記録されなかった応答は、どのエアタイムの列にも入らない。
  そこで、応答を求めるフレームごとに、応答1回分の送信時間を推定する。合計に足すかどうかは使う側で決める。

  対象と値:
    A-MPDU（ampdu_id のあるまとまり）: 最後のサブフレームの行に、Block Ack（BA_LEN バイト）1回分
    まとめずに送ったユニキャストのデータフレーム（type 2、宛先がユニキャスト）: ACK（ACK_LEN バイト）1回分
    上のどちらかで、直後に応答（ACK か Block Ack）が記録されている: 0（その応答は記録された行のエアタイムに入っている）
    それ以外のフレーム: 空欄
  応答のレート: 応答する機器（宛先）と、このフレームの送信速度の組み合わせについて、ファイル内に記録された
    ACK/CTS のいちばん多いレート（response_rate_map）。記録が無ければ規格の必須レート（fallback_response_rate）。
  前提と限界: 応答が必ず返ったとみなす（受信に失敗して応答が無かった送信も数えるので、その分は大きめになる）。
    SIFS（応答の前の待ち時間）は含まない。ユニキャストの管理フレーム（Action など）への ACK は対象外。
  df は時刻順で、infer_tx と group_ampdu の後であること。
  """
  rates = pd.Series([phy_rate(m, b, g, r) for m, b, g, r in
                     zip(df["mcs"], df["bw40"], df["short_gi"], df["rate"])], index=df.index)
  rate_map = response_rate_map(df, rates)

  # 直後に、このフレームへの応答が記録されているか
  nxt = df.shift(-1)
  near = (nxt["time"] - df["time"]) < max_gap
  ack_next = (nxt["type"] == 1) & (nxt["subtype"] == SUBTYPE_ACK) & nxt["tx_inferred"].eq(True) & (nxt["dst"] == df["src"])
  ba_next = (nxt["type"] == 1) & (nxt["subtype"] == SUBTYPE_BA) & (nxt["dst"] == df["src"]) & (nxt["src"] == df["dst"])
  recorded = near & (ack_next | ba_next)

  unicast = df["dst"].map(lambda a: isinstance(a, str) and classify_cast(a) == "unicast")
  in_ampdu = df["ampdu_id"].notna()
  last = in_ampdu & (df["ampdu_pos"] == df.groupby("ampdu_id")["ampdu_pos"].transform("max"))
  single = (df["type"] == 2) & df["src"].notna() & unicast & ~in_ampdu

  est = pd.Series(float("nan"), index=df.index)
  for i in df.index[(last | single) & rates.notna()]:
    if recorded[i]:
      est[i] = 0.0
      continue
    key = (df.at[i, "dst"], round(rates[i], 1))
    rate, sp = rate_map.get(key) or fallback_response_rate(rates[i])
    size = BA_LEN if last[i] else ACK_LEN
    freq = df.at[i, "freq"]
    est[i] = calc_airtime(size, rate, sp, None, False, False, None if pd.isna(freq) else freq)
  df["airtime_resp_est"] = est
  return df


def report_ampdu(df):
  """A-MPDU と推定したまとまりの数と、エアタイムの差を表示する"""
  n = df["ampdu_id"].nunique()
  if n == 0:
    return
  rows = int(df["ampdu_id"].notna().sum())
  before = df["airtime"].sum() / 1e6
  after = df["airtime_ampdu"].sum() / 1e6
  print(f"  A-MPDU と推定: {n}個（サブフレーム {rows}行）。"
        f"エアタイム合計 {before:.3f}秒 → まとまり単位 {after:.3f}秒")


def report_tx(df):
  """ACK/CTS のうち、送信元を推定できた割合を表示する

  推定できない ACK は、応答の元のフレーム（データなど）をモニターが取りこぼした可能性が高い。
  そのため、この割合はモニターの取りこぼしの目安にもなる。
  """
  is_ack = (df["type"] == 1) & (df["subtype"] == SUBTYPE_ACK)
  is_cts = (df["type"] == 1) & (df["subtype"] == SUBTYPE_CTS)
  resp = is_ack | is_cts
  if not resp.any():
    return
  ok = df["tx_inferred"]
  cts_self = is_cts & ok & (df["tx"] == df["dst"])  # 送信元＝宛先なら CTS-to-self とみなしたもの
  print(f"  ACK/CTS の送信元を推定: {int((resp & ok).sum())}/{int(resp.sum())}件"
        f"（{(resp & ok).sum() / resp.sum() * 100:.1f}%。"
        f"ACK {int((is_ack & ok).sum())}/{int(is_ack.sum())}、"
        f"CTS {int((is_cts & ok).sum())}/{int(is_cts.sum())}、うち CTS-to-self {int(cts_self.sum())}）")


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

  列（前から）: file, duration_s, <key>, frames, missing, airtime_us, airtime_s, occupancy,
    airtime_ampdu_us, occupancy_ampdu（A-MPDU をまとまり単位で計算した airtime_ampdu 列から）,
    rssi_mean, rssi_median（rssi が 0 の行は記録されていないとみなして除く）
  """
  duration = df["time"].max() - df["time"].min()
  # rssi が 0 の行は「記録されていない」（A-MPDU の2個目以降など）。平均・中央値から除く
  df = df.assign(_rssi=df["rssi"].mask(df["rssi"] == RSSI_MISSING))

  # dropna=False: key が空欄（rate や mcs など）の行も、空欄という1つの分類として残す。
  # 付けないと、空欄の行が黙って集計から消え、占有率の合計が全体より小さくなる
  table = df.groupby(key, dropna=False).agg(
    frames=("airtime", "size"),                         # フレーム数
    missing=("airtime", lambda x: int(x.isna().sum())), # エアタイムを計算できなかった数
    airtime_us=("airtime", "sum"),                      # エアタイム合計（マイクロ秒）
    airtime_ampdu_us=("airtime_ampdu", "sum"),          # A-MPDU をまとまり単位で計算したエアタイム合計
    rssi_mean=("_rssi", "mean"),                        # 受信信号強度の平均（dBm。0 を除く）
    rssi_median=("_rssi", "median"),                    # 受信信号強度の中央値（dBm。0 を除く）
  ).reset_index()

  table["airtime_s"] = table["airtime_us"] / 1e6  # 秒に直す
  # 観測時間が0（フレームが1つだけ等）なら、占有率は出せないので空欄にする
  table["occupancy"] = table["airtime_s"] / duration if duration > 0 else float("nan")
  table["occupancy_ampdu"] = table["airtime_ampdu_us"] / 1e6 / duration if duration > 0 else float("nan")
  table.insert(0, "file", df["file"].iloc[0])  # 先頭にファイル名の列を入れる
  table.insert(1, "duration_s", duration)      # 観測時間の列を入れる
  # 以前からある列を前に、新しい列を後ろに並べる
  old = ["file", "duration_s", key, "frames", "missing", "airtime_us", "airtime_s", "occupancy"]
  new = ["airtime_ampdu_us", "occupancy_ampdu", "rssi_mean", "rssi_median"]
  return table[old + new]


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
  # 任意の引数。ACK/CTS の送信元を推定する時に「直前のフレームへの応答」とみなす時刻差の上限（秒）
  parser.add_argument("--resp-gap", type=float, default=DEFAULT_RESP_GAP,
                      help=f"ACK/CTS を直前のフレームへの応答とみなす時刻差の上限（秒。既定: {DEFAULT_RESP_GAP}）")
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
    df = analyze_file(path, devices, args.resp_gap)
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
    report_tx(df)
    report_ampdu(df)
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
