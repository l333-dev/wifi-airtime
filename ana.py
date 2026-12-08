"""無線LANキャプチャ(pcap/pcapng)から、フレームごとのエアタイムを計算して集計する。

特定の実験や機器構成に依存しない、汎用の解析ツール。
実験ごとの比較や作図は、このプログラムが出したCSVを読む別のスクリプトで行う（experiments/ を参照）。

使い方:
  python ana.py キャプチャのフォルダ [-o 出力フォルダ] [--devices 機器対応表.csv]
                [--group-by 列名,列名,...] [--no-all] [--resp-gap 秒]

出力（すべて出力フォルダに保存）:
  <ファイル名>.csv     1フレーム1行の表（ファイルごと。analyze_file）
  all.csv              全ファイルの表を縦につないだもの（確認用。--no-all で作らない）
  summary_<列名>.csv   ファイル×切り口ごとの占有時間・占有率（summarize。切り口は --group-by で選ぶ）
  beacon_capture.csv   ファイル×Beacon送信元ごとの取得率（beacon_capture）
  exchanges.csv        フレーム交換（RTS/CTS/データ/ACK などの1組）ごとのエアタイム（exchange_table）

エアタイムを計算できる方式:
  CCK/DSSS、OFDM（802.11a/g）、HT（802.11n、MCS 0〜31）。RadioTapヘッダ付きのキャプチャが必要。
  VHT（11ac）、HE（11ax）、RadioTap以外の形式（PPIなど）は計算できず、件数と内訳を表示して集計から外す。
  エアタイムはフレームの送信時間（プリアンブル＋ヘッダ＋データ）だけで、SIFS/DIFS/バックオフは含まない
  （exchanges.csv だけは SIFS を含む）。
"""

import argparse
import math
from pathlib import Path

import pandas as pd
from scapy.all import PcapReader, Dot11, Dot11Beacon, Dot11QoS, RadioTap
from scapy.all import Dot11EltDSSSet
from scapy.all import ARP, EAPOL, ICMP, IP, IPv6, TCP, UDP


# ============================================================
# 設定値
# ============================================================

# RadioTap の Flags のビット
FLAG_SHORT_PREAMBLE = 0x02  # ショートプリアンブルで送られた
FLAG_FCS = 0x10             # キャプチャデータの末尾に FCS が入っている
FLAG_BAD_FCS = 0x40         # 受信時に FCS が合わなかった
FCS_LEN = 4                 # FCS の長さ（バイト）

# 2.4GHz帯の OFDM 系に付く信号拡張（マイクロ秒）と、5GHz帯とみなす周波数の下限（MHz）
SIGNAL_EXTENSION_US = 6
FREQ_5GHZ_START = 3000

BROADCAST = "ff:ff:ff:ff:ff:ff"

# device 列のうち、自分の機器ではない値（device_name）
NOT_OWN_DEVICES = {"external", "no_src", "unknown"}

# 集計の切り口の既定値（--group-by）。列名ごとに summary_<列名>.csv ができる
DEFAULT_GROUP_KEYS = ["type", "cast", "device", "retry", "retry_or_retx", "proto", "ch_match"]

TU_S = 1024e-6     # 1TU（Beacon の送信間隔の単位）の長さ（秒）
SEQ_MODULO = 4096  # シーケンス番号は 0〜4095 で一周する

# 制御フレーム（type 1）のサブ種別
SUBTYPE_RTS = 11
SUBTYPE_CTS = 12
SUBTYPE_ACK = 13
SUBTYPE_BA = 9    # Block Ack
SUBTYPE_BAR = 8   # Block Ack Request

# 管理フレーム（type 0）のサブ種別
SUBTYPE_PROBE_REQ = 4
SUBTYPE_PROBE_RESP = 5
SUBTYPE_BEACON = 8

# (type, subtype) ごとのフレームの種類の短い名前（exchange_table）
FRAME_KIND = {
  (0, 0): "AssocReq", (0, 1): "AssocResp", (0, 2): "ReassocReq", (0, 3): "ReassocResp",
  (0, 4): "ProbeReq", (0, 5): "ProbeResp", (0, 8): "Beacon", (0, 10): "Disassoc",
  (0, 11): "Auth", (0, 12): "Deauth", (0, 13): "Action", (0, 14): "ActionNoAck",
  (1, 2): "Trigger", (1, 4): "BFRPoll", (1, 5): "NDPA", (1, 7): "CtrlWrapper",
  (1, 8): "BAR", (1, 9): "BA", (1, 10): "PSPoll", (1, 11): "RTS", (1, 12): "CTS", (1, 13): "ACK",
  (1, 14): "CFEnd", (1, 15): "CFEndAck",
  (2, 0): "Data", (2, 4): "Null", (2, 8): "QoSData", (2, 12): "QoSNull",
}

# SIFS（マイクロ秒。sifs_us）
SIFS_24GHZ_US = 10
SIFS_5GHZ_US = 16

# 取りこぼしの補正（estimate_capture、flow_capture）
CAPTURE_MAX_STEP = 64      # シーケンス番号がこれより大きく飛んだ所は、取りこぼしではなく流れの切れ目とみなす
CAPTURE_MIN_EXPECTED = 20  # 送られたはずの番号がこれ未満の流れは、ぶれるので使わない
CAPTURE_MIN_RATE = 0.5     # 取得率がこれ未満の送信元（受信できる限界に近い遠くの送信元）は補正しない

# 応答フレームの長さ（バイト、FCS込み。estimate_response）
ACK_LEN = 14  # Frame Control(2) + Duration(2) + RA(6) + FCS(4)
BA_LEN = 32   # ACK_LEN + TA(6) + BA Control(2) + 開始シーケンス番号(2) + ビットマップ(8)。Compressed Block Ack

# 応答のレートを記録から決められない時に使う、規格の必須レート（Mbps。fallback_response_rate）
MANDATORY_CCK = [1.0, 2.0, 5.5, 11.0]
MANDATORY_OFDM = [6.0, 12.0, 24.0]

# 同じ TA・RA・シーケンス番号のフレームを再送とみなす時間の範囲（秒。mark_retx）
RETX_WINDOW_S = 1.0

# 「直後に続いた」とみなす受信時刻の差の上限（秒。follows_closely。--resp-gap）
DEFAULT_RESP_GAP = 0.002

# 「直後に続いた」とみなす、TSFT で測った「前の送信の終わり → 次の送信の始まり」の範囲（マイクロ秒。follows_closely）
RESP_TSFT_MIN_US = -250
RESP_TSFT_MAX_US = 300
# TSFT の差と受信時刻の差がこれ以上食い違えば、TSFT の系列が入れ替わったとみなす（マイクロ秒）
TSFT_SERIES_JUMP_US = 1_000_000

# UDP のポート番号と、proto 列に使う名前
UDP_PORT_NAMES = {
  5353: "mDNS",
  67: "DHCP", 68: "DHCP",
  5355: "LLMNR",
  1900: "SSDP",
  137: "NetBIOS", 138: "NetBIOS",
  123: "NTP",
  53: "DNS",
}

# CCK/DSSS の速度（Mbps）。これ以外の速度は OFDM として計算する
# （ChannelFlags の "Dynamic_CCK_OFDM" にも "CCK" の文字が含まれるため、文字列では判定しない）
CCK_RATES = {1.0, 2.0, 5.5, 11.0}

# HT の1空間ストリーム・1シンボルあたりのデータビット数（MCS 0〜7。IEEE 802.11-2020 19章）
HT_BITS_20MHZ = [26, 52, 78, 104, 156, 208, 234, 260]
HT_BITS_40MHZ = [54, 108, 162, 216, 324, 432, 486, 540]

# 空間ストリーム数ごとの HT-LTF の数
HT_LTF_COUNT = {1: 1, 2: 2, 3: 4, 4: 4}

# A-MPDU（group_ampdu）
AMPDU_DELIMITER = 4    # サブフレームの先頭のデリミタの長さ（バイト）
AMPDU_ALIGN = 4        # サブフレームのパディングの境界（バイト）
AMPDU_SEQ_WINDOW = 64  # 1つの A-MPDU に入るシーケンス番号の範囲（Block Ack のウィンドウ）
AMPDU_TSFT_TOL_US = 16 # サブフレームの TSFT と、前のサブフレームの送信時間とのずれの許容幅（マイクロ秒）

# この値の rssi は「記録されていない」とみなす（このモニターは A-MPDU の2個目以降を 0 にする）
RSSI_MISSING = 0


# ============================================================
# エアタイムの計算（すべてマイクロ秒で返す）
# ============================================================

def airtime_cck(frame_len, rate, short_preamble):
  """CCK/DSSS（1, 2, 5.5, 11 Mbps。802.11b の方式）で、フレーム1つの送信時間（マイクロ秒）を返す

  動作:
    プリアンブル＋PLCPヘッダの固定時間（ロング 192µs、ショート 96µs）に、
    データ部の時間（ビット数 ÷ 速度。端数は切り上げ）を足す。
    1Mbps はショートプリアンブルを使えないので、short_preamble でもロングで計算する。
  引数:
    frame_len: 802.11 フレームの長さ（バイト、FCS込み）
    rate: 送信速度（Mbps）
    short_preamble: True ならショートプリアンブル
  """
  if short_preamble and rate != 1.0:
    header = 96   # ショートプリアンブル(72) + PLCPヘッダ(24)
  else:
    header = 192  # ロングプリアンブル(144) + PLCPヘッダ(48)
  return header + math.ceil(frame_len * 8 / rate)


def signal_extension(freq):
  """信号拡張（Signal Extension）の長さ（マイクロ秒）を返す

  意味:
    2.4GHz帯の OFDM 系（ERP-OFDM、HT）のフレームは、最後に 6µs の信号拡張が付く。5GHz帯では付かない。
  動作:
    freq が 5GHz帯（FREQ_5GHZ_START 以上）なら 0、それ以外は SIGNAL_EXTENSION_US（6）。
    freq が分からない（None）時は、この研究の前提の 2.4GHz帯とみなす。
  引数:
    freq: 周波数（MHz）
  """
  if freq is not None and freq >= FREQ_5GHZ_START:
    return 0
  return SIGNAL_EXTENSION_US


def airtime_ofdm(frame_len, rate, freq):
  """OFDM（6〜54 Mbps。2.4GHzの ERP-OFDM＝802.11g、5GHzの 802.11a）で、フレーム1つの送信時間（マイクロ秒）を返す

  動作:
    1. 送るビット数 = SERVICE(16) + データ(8×長さ) + TAIL(6)
    2. シンボル数 = 送るビット数 ÷ 1シンボル（4µs）で運べるビット数（速度×4）。端数は切り上げ
    3. 送信時間 = プリアンブル＋SIGNAL（20µs）+ シンボル数×4µs + 信号拡張（signal_extension）
  引数:
    frame_len: フレームの長さ（バイト、FCS込み）
    rate: 送信速度（Mbps）
    freq: 周波数（MHz）。信号拡張を足すかどうかの判定に使う
  """
  bits_per_symbol = rate * 4
  n_sym = math.ceil((16 + 8 * frame_len + 6) / bits_per_symbol)
  return 20 + n_sym * 4 + signal_extension(freq)


def ht_bits_per_symbol(mcs, bw40):
  """HT（802.11n）の1シンボルで運べるデータビット数を返す

  動作:
    MCS 番号を、空間ストリーム数（mcs // 8 + 1）と変調・符号化率の番号（mcs % 8）に分け、
    帯域幅ごとの表（HT_BITS_20MHZ / HT_BITS_40MHZ）の値にストリーム数を掛ける。
  引数:
    mcs: MCS 番号
    bw40: True なら 40MHz幅、False なら 20MHz幅
  戻り値:
    ビット数。MCS が 0〜31 以外（または None）なら None
  """
  if mcs is None or not 0 <= mcs <= 31:
    return None
  streams = mcs // 8 + 1
  table = HT_BITS_40MHZ if bw40 else HT_BITS_20MHZ
  return table[mcs % 8] * streams


def airtime_ht(frame_len, mcs, bw40, short_gi, freq):
  """HT-mixed（802.11n）で、フレーム1つ（または A-MPDU 全体）の送信時間（マイクロ秒）を返す

  動作:
    1. プリアンブル = L-STF(8) + L-LTF(8) + L-SIG(4) + HT-SIG(8) + HT-STF(4) + HT-LTF(4×個数)。
       HT-LTF の個数は空間ストリーム数で決まる（HT_LTF_COUNT）
    2. シンボル数 = (SERVICE(16) + データ(8×長さ) + TAIL(6)) ÷ 1シンボルのビット数（ht_bits_per_symbol）。切り上げ
    3. データ部の時間 = シンボル数×4µs。ショートGI では1シンボル 3.6µs で、合計を 4µs 単位に切り上げる
    4. 送信時間 = プリアンブル + データ部の時間 + 信号拡張（signal_extension）
  引数:
    frame_len: 1フレームなら MPDU の長さ。A-MPDU なら PSDU 全体の長さ（group_ampdu を参照）
    mcs: MCS 番号（0〜7 は1ストリーム、8〜15 は2ストリーム…）
    bw40: True なら 40MHz幅、False なら 20MHz幅
    short_gi: True ならショートガードインターバル
    freq: 周波数（MHz）。信号拡張を足すかどうかの判定に使う
  戻り値:
    送信時間（マイクロ秒）。MCS が 0〜31 以外なら None
  まだ補正していない点:
    - LDPC（fec 列が1）のフレームは TAIL(6ビット) が無いが、ここでは足している
    - STBC（stbc 列が1以上）のフレームはシンボル数を偶数に切り上げるが、ここではしていない
  """
  bits_per_symbol = ht_bits_per_symbol(mcs, bw40)
  if bits_per_symbol is None:
    return None
  streams = mcs // 8 + 1
  preamble = 8 + 8 + 4 + 8 + 4 + 4 * HT_LTF_COUNT[streams]

  n_sym = math.ceil((16 + 8 * frame_len + 6) / bits_per_symbol)
  if short_gi:
    # 3.6µs × n_sym を 4µs 単位に切り上げる。浮動小数点の誤差を避けるため整数で計算する（3.6 / 4 = 9 / 10）
    data_time = 4 * ((n_sym * 9 + 9) // 10)
  else:
    data_time = n_sym * 4

  return preamble + data_time + signal_extension(freq)


def calc_airtime(frame_len, rate, short_preamble, mcs, bw40, short_gi, freq):
  """フレームの方式（HT / CCK / OFDM）を見分けて、送信時間（マイクロ秒）を返す

  動作:
    mcs があれば HT（airtime_ht）。無ければ rate で見分け、1/2/5.5/11 Mbps は CCK（airtime_cck）、
    それ以外は OFDM（airtime_ofdm）で計算する。
  引数:
    analyze_file が RadioTap から読んだ値（frame_len、rate、short_preamble、mcs、bw40、short_gi、freq）
  戻り値:
    送信時間（マイクロ秒）。長さか速度が分からない時や、MCS が範囲外の時は None
  """
  if frame_len is None:
    return None
  if mcs is not None:
    return airtime_ht(frame_len, mcs, bw40, short_gi, freq)
  if rate is None:
    return None
  # CCK には信号拡張が無いので freq を渡さない
  if rate in CCK_RATES:
    return airtime_cck(frame_len, rate, short_preamble)
  return airtime_ofdm(frame_len, rate, freq)


# ============================================================
# 分類
# ============================================================

def classify_cast(dst):
  """MAC アドレスを broadcast / multicast / unicast に分ける

  動作:
    ff:ff:ff:ff:ff:ff なら broadcast。それ以外で、先頭オクテットの最下位ビット（グループビット）が
    1 なら multicast、0 なら unicast。
  引数:
    dst: MAC アドレス（文字列）
  戻り値:
    "broadcast" / "multicast" / "unicast"。dst が None なら "unknown"
  """
  if dst is None:
    return "unknown"
  dst = dst.lower()
  # ブロードキャストもグループビットが1なので、先に調べる
  if dst == BROADCAST:
    return "broadcast"
  first_octet = int(dst.split(":")[0], 16)
  if first_octet & 1:
    return "multicast"
  return "unicast"


def destination_address(d):
  """フレームの本当の宛先（DA: Destination Address）を返す

  意味:
    データフレームの addr1 は「この区間（無線の1区間）の受信者」で、本当の宛先とは限らない。
    例えば STA→AP のデータの addr1 は AP で、本当の宛先は addr3 に入っている。
  動作:
    ToDS / FromDS ビットで、どのアドレス欄が DA かを決める。
      ToDS=0           → DA = addr1（AP→STA、または直接通信）
      ToDS=1, FromDS=0 → DA = addr3（STA→AP。addr1 は AP）
      ToDS=1, FromDS=1 → DA = addr3（WDS/メッシュなどの4アドレス形式）
    管理・制御フレームは addr1 が宛先。
  引数:
    d: scapy の Dot11（802.11 ヘッダ）
  """
  if d.type == 2 and d.FCfield.to_DS:
    return d.addr3
  return d.addr1


def bss_address(d):
  """フレームが属する BSS の BSSID（AP のアドレス）を返す

  動作:
    管理フレームは addr3。データフレームは ToDS / FromDS で決める。
      ToDS=0, FromDS=0 → addr3（直接通信や IBSS）
      ToDS=1, FromDS=0 → addr1（STA→AP）
      ToDS=0, FromDS=1 → addr2（AP→STA）
      ToDS=1, FromDS=1 → None（WDS。BSSID の欄が無い）
    制御フレームには BSSID の欄が無いので None（assign_channel でアドレスから補う）。
    ブロードキャストの BSSID（Probe Request など、どの BSS にも属さない）も None にする。
  引数:
    d: scapy の Dot11（802.11 ヘッダ）
  戻り値:
    BSSID（文字列）。分からなければ None
  """
  if d.type == 0:
    bssid = d.addr3
  elif d.type == 2:
    to_ds, from_ds = bool(d.FCfield.to_DS), bool(d.FCfield.from_DS)
    if to_ds and from_ds:
      return None
    bssid = d.addr1 if to_ds else d.addr2 if from_ds else d.addr3
  else:
    return None
  if bssid is None or classify_cast(bssid) != "unicast":
    return None
  return bssid


def classify_proto(p, d):
  """フレームの中身のプロトコルを、短い名前で返す（例: ARP、mDNS、TCP）

  動作:
    管理フレームは "mgmt"、制御フレームは "ctrl"。データフレームは次の順に調べ、最初に当てはまった名前にする。
      Null / QoS Null → "null"、暗号化 → "encrypted"、ARP、EAPOL、
      UDP（送信元か宛先のポートが UDP_PORT_NAMES にあればその名前、無ければ "UDP_other"）、TCP、ICMP、
      IPv6 のその他 → "IPv6_other"、IGMP、IPv4 のその他 → "IPv4_other"、どれでもない → "other"
  引数:
    p: scapy のパケット全体
    d: そのパケットの Dot11（802.11 ヘッダ）
  """
  if d.type == 0:
    return "mgmt"
  if d.type == 1:
    return "ctrl"
  if d.subtype in (4, 12):
    return "null"
  if d.FCfield.protected:
    return "encrypted"
  if p.haslayer(ARP):
    return "ARP"
  if p.haslayer(EAPOL):
    return "EAPOL"
  if p.haslayer(UDP):
    u = p[UDP]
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
      return "IGMP"
    return "IPv4_other"
  return "other"


def ip_destination(p):
  """パケットの IP の宛先アドレス（IPv4 か IPv6）を返す。IP でなければ None"""
  if p.haslayer(IP):
    return p[IP].dst
  if p.haslayer(IPv6):
    return p[IPv6].dst
  return None


def load_devices(path):
  """機器対応表の CSV を読み、{MACアドレス: 機器名} の辞書を返す

  動作:
    列 mac、name を読み、MAC アドレスは小文字に、前後の空白は除いてそろえる。
    # から始まる行はコメントとして無視する。
  引数:
    path: 対応表のパス。None（--devices を指定しなかった）なら、何も読まずに None を返す
  """
  if path is None:
    return None
  table = pd.read_csv(path, dtype=str, comment="#")
  return {mac.strip().lower(): name.strip() for mac, name in zip(table["mac"], table["name"])}


def device_name(src, devices):
  """送信元の MAC アドレスを、機器対応表の機器名に置き換える

  動作:
    対応表が無い → "unknown"
    送信元が分からない（推定できなかった ACK/CTS など。空欄や NaN）→ "no_src"
    対応表にあるアドレス → その機器名
    対応表に無いアドレス → "external"（自分の機器以外の電波）
  引数:
    src: 送信元の MAC アドレス（analyze_file では tx 列の値）
    devices: load_devices の戻り値
  """
  if devices is None:
    return "unknown"
  # 表の空欄は NaN になるので、文字列かどうかで判定する
  if not isinstance(src, str):
    return "no_src"
  return devices.get(src.lower(), "external")


def follows_closely(df, max_gap=DEFAULT_RESP_GAP):
  """各行が「1つ前の行の直後に、応答の間隔で続いた」かどうかを返す

  意味:
    ACK/CTS の送信元の推定（infer_tx）、記録された応答の判定（estimate_response）、
    フレーム交換のまとめ（group_exchange）で、「2つのフレームが続けて送られたか」を同じ基準で判定する。
  動作:
    次のどちらかなら True。
    1. TSFT（mac_ts 列。モニター内部の時計、マイクロ秒）で見た
         「1つ前の送信の終わり → この行の送信の始まり」
         = この行の mac_ts − 1つ前の mac_ts − 1つ前のエアタイム（airtime_ampdu、無ければ airtime）
       が RESP_TSFT_MIN_US〜RESP_TSFT_MAX_US の範囲。
       ただし「TSFT の差」と「受信時刻の差」が TSFT_SERIES_JUMP_US 以上食い違う所は、
       TSFT の系列が入れ替わったとみなし、この判定を使わない
    2. 受信時刻（time 列）の差が max_gap 秒未満
    1 は、受信時刻のずれ（1つの A-MPDU の中でも最大 13ms）で 2 では切れてしまう組を拾うため。
    2 は、TSFT では離れていても応答とみなしたい組（モニターが取りこぼした再送への ACK など）を残すため。
    mac_ts 列かエアタイムの列が無い表では、2 だけで判定する。
  引数:
    df: フレームの表（時刻順に並んでいること）
    max_gap: 受信時刻の差の上限（秒。--resp-gap）
  戻り値:
    df と同じ行の bool の Series。先頭の行は False
  """
  host_gap = df["time"] - df["time"].shift()
  host_ok = (host_gap < max_gap).fillna(False).astype(bool)
  air_col = "airtime_ampdu" if "airtime_ampdu" in df.columns else "airtime"
  if "mac_ts" not in df.columns or air_col not in df.columns:
    return host_ok
  ts = df["mac_ts"].astype(float)
  d_ts = ts - ts.shift()
  same_series = (d_ts - host_gap * 1e6).abs() < TSFT_SERIES_JUMP_US
  end_gap = d_ts - df[air_col].astype(float).shift()
  tsft_ok = (same_series & end_gap.between(RESP_TSFT_MIN_US, RESP_TSFT_MAX_US)).fillna(False).astype(bool)
  return host_ok | tsft_ok


def infer_tx(df, max_gap=DEFAULT_RESP_GAP):
  """ACK と CTS の送信元を推定し、tx 列（送信元）と tx_inferred 列を足す

  意味:
    ACK と CTS には送信元アドレス（addr2）が無いので、そのままでは機器に割り当てられない。
    ユニキャストに付く ACK のコストを、送った機器の分として数えるために送信元を推定する。
  動作:
    1. 表を時刻順に並べ直す（同じ時刻の行は元の順番のまま）
    2. 次の条件をすべて満たす ACK/CTS は、直前のフレームの dst（直前のフレームの受信者）を送信元とする
       - 直前のフレームの src が、この ACK/CTS の dst と同じ
       - 直前のフレームの直後に続いた（follows_closely）
       - 直前のフレームの dst がユニキャスト（ブロードキャスト・マルチキャストには応答が返らないため）
       - CTS の場合は、直前のフレームが RTS
    3. 当てはまらない ACK/CTS の送信元は不明（空）にする。直前に一致する RTS が無い CTS は、
       CTS-to-self なのか、RTS をモニターが取りこぼした応答の CTS なのかを区別できないため、決めつけない
    4. ACK/CTS 以外の行は tx = src
  引数:
    df: analyze_file で作ったフレームの表
    max_gap: 受信時刻の差の上限（秒）。follows_closely に渡す
  戻り値:
    時刻順に並べ直し、src 列のすぐ後ろに tx 列と tx_inferred 列（送信元を推定できた ACK/CTS なら True）を足した表
  """
  # kind="stable": 同じ時刻の行は元の順番のまま
  df = df.sort_values("time", kind="stable").reset_index(drop=True)
  if df.empty:
    df["tx"] = df["src"]
    df["tx_inferred"] = pd.Series(dtype=bool)
    return df

  prev_src = df["src"].shift()
  prev_dst = df["dst"].shift()
  prev_is_rts = (df["type"].shift() == 1) & (df["subtype"].shift() == SUBTYPE_RTS)
  close = follows_closely(df, max_gap)

  is_ack = (df["type"] == 1) & (df["subtype"] == SUBTYPE_ACK)
  is_cts = (df["type"] == 1) & (df["subtype"] == SUBTYPE_CTS)

  prev_unicast = prev_dst.map(lambda a: isinstance(a, str) and classify_cast(a) == "unicast")

  # dst.notna(): 空欄どうし（NaN と NaN）を一致とみなさないため
  match = df["dst"].notna() & (prev_src == df["dst"]) & close & prev_unicast

  ack_ok = is_ack & match
  cts_ok = is_cts & match & prev_is_rts

  tx = df["src"].where(~(is_ack | is_cts), None)
  tx = tx.mask(ack_ok | cts_ok, prev_dst)

  pos = df.columns.get_loc("src") + 1
  df.insert(pos, "tx", tx)
  df.insert(pos + 1, "tx_inferred", ack_ok | cts_ok)
  return df


def unwrap_seq(seq):
  """0〜4095 で一周するシーケンス番号を、一周をまたいでも増え続ける通し番号に直す

  動作:
    直前の番号との差を -2048〜2047 の範囲に直して、先頭の番号から足していく。
    4095 → 0 は +1（一周した）、10 → 8 は -2（再送などで少し戻った）とみなす。
  引数:
    seq: 1つの送信の流れ（TA→RA）の番号を時刻順に並べた Series
  戻り値:
    通し番号の Series（seq と同じ index）
  """
  step = seq.diff().fillna(0)
  step = (step + SEQ_MODULO // 2) % SEQ_MODULO - SEQ_MODULO // 2
  return seq.iloc[0] + step.cumsum() if len(seq) else seq


def mark_retx(df, window=RETX_WINDOW_S):
  """シーケンス番号から再送を見つけ、retx 列と retry_or_retx 列を足す

  意味:
    Retry ビット（retry 列）を立てずに、同じシーケンス番号を（MCS を下げるなどして）送り直す機器がある
    （この研究の AP）。そのため Retry ビットとは別に、番号から再送を見つける。
  動作:
    1. 送信元（src）・受信者（dst）・TID ごとの流れに分ける。シーケンス番号は TID ごとに別に数えられるため
       （IEEE 802.11-2020 10.3.2.14）。QoS でないフレーム（管理、非 QoS Data）は TID の無い1つの流れにする
    2. 流れごとに番号を通し番号に直し（unwrap_seq）、一周して同じ番号に戻っただけのフレームを再送と間違えないようにする
    3. 同じ通し番号（frag 列があればフラグメント番号も同じ）のフレームが、直前 window 秒以内にあれば retx = True
    シーケンス番号か送信元・受信者の無いフレーム（ACK/CTS など）は False。tid 列が無い表では TID を区別しない。
  引数:
    df: フレームの表（時刻順に並んでいること。infer_tx の後に呼ぶ）
    window: 同じ番号を探す範囲（秒）
  戻り値:
    retry 列のすぐ後ろに retx 列、その後ろに retry_or_retx 列（retry か retx が True）を足した表
  """
  retx = pd.Series(False, index=df.index)
  has = df["seq"].notna() & df["src"].notna() & df["dst"].notna()
  tid = df["tid"].fillna(-1) if "tid" in df.columns else pd.Series(-1, index=df.index)
  for _, g in df[has].groupby([df["src"], df["dst"], tid], sort=False):
    useq = unwrap_seq(g["seq"].astype(float))
    key = [useq, g["frag"].fillna(0)] if "frag" in g.columns else useq
    prev_time = g["time"].groupby(key).shift()
    retx.loc[g.index] = (g["time"] - prev_time) <= window
  df.insert(df.columns.get_loc("retry") + 1, "retx", retx)
  df.insert(df.columns.get_loc("retx") + 1, "retry_or_retx", df["retry"].astype(bool) | retx)
  return df


def ampdu_subframe_len(frame_len, last):
  """A-MPDU のサブフレーム1つの長さ（バイト）を返す

  動作:
    デリミタ（4バイト）+ MPDU の長さ + 4バイト境界までのパディング。
    最後のサブフレームはパディングしない（HT の A-MPDU の決まり。最大3バイトの差）。
  引数:
    frame_len: MPDU の長さ（バイト、FCS込み）
    last: True なら A-MPDU の最後のサブフレーム
  """
  n = AMPDU_DELIMITER + frame_len
  if not last:
    n += (-n) % AMPDU_ALIGN
  return n


def group_ampdu(df, tol=AMPDU_TSFT_TOL_US):
  """A-MPDU のまとまりを推定し、まとまりを1回の送信として計算したエアタイムの列を足す

  意味:
    A-MPDU は、複数のフレーム（サブフレーム）を1回の送信にまとめたもので、プリアンブルは1回しか付かない。
    モニターはサブフレームを1行ずつ記録するので、1行ごとに計算した airtime 列ではプリアンブルを重ねて数えてしまう。
  動作:
    1. 時刻順に見て、次の条件をすべて満たす行を「1つ前の行と同じ A-MPDU の続き」とする
       - どちらも HT のフレーム
       - この行の rssi が 0（このモニター（rtl8xxxu）は、2個目以降のサブフレームの rssi を 0 にする）
       - 送信元(TA)・宛先(RA)・MCS・帯域幅・GI が同じ
       - シーケンス番号の差が 1〜63（Block Ack の再送で番号が飛ぶことがあるので、連続とは限らない）
       - TSFT の差が、1つ前のサブフレームの送信時間と tol マイクロ秒以内で一致する
         （サブフレームの TSFT は、そのサブフレームが始まった時刻を指すため）
    2. 続きでない行から新しいまとまりが始まる。2行以上のまとまりだけを A-MPDU とする
    3. A-MPDU ごとに、サブフレームの長さ（ampdu_subframe_len）の合計で1回の送信時間を計算し（airtime_ht）、
       各サブフレームの長さの割合で分ける
    先頭（や途中）のサブフレームをモニターが取りこぼすと、rssi が 0 の行から新しいまとまりが始まる。
    TSFT が一周する所や系列が入れ替わる所では、ずれが大きくなるのでまとまりが切れる。
    rssi が全部のサブフレームに記録されるモニターでは、まとまりは見つからない（airtime_ampdu = airtime）。
  引数:
    df: フレームの表（時刻順に並んでいること。infer_tx の後に呼ぶ）
    tol: TSFT のずれの許容幅（マイクロ秒）
  戻り値:
    次の列を足した表
      ampdu_id:      A-MPDU の番号（ファイル内で1から）。まとまっていないフレームは空欄
      ampdu_pos:     A-MPDU の中での順番（先頭が1）。まとまっていないフレームは空欄
      airtime_ampdu: A-MPDU の1回の送信時間を、サブフレームの長さの割合で分けた値（マイクロ秒）。
                     まとまりの合計は1回の送信時間に一致する。まとまっていないフレームは airtime と同じ
  """
  ht = df["mcs"].notna() & df["src"].notna() & df["mac_ts"].notna()
  prev = df.shift()
  prev_ht = ht.shift(fill_value=False)

  # 1つ前のサブフレームの送信時間（マイクロ秒。最後のサブフレームではないので、パディング込み）
  prev_bits = [ht_bits_per_symbol(int(m), bool(b)) if prev_ok else None
               for m, b, prev_ok in zip(prev["mcs"], prev["bw40"], prev_ht)]
  prev_bits = pd.Series(prev_bits, index=df.index, dtype=float)
  sym_us = prev["short_gi"].eq(True).map({True: 3.6, False: 4.0})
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

  group = (~join).cumsum()
  size = group.map(group.value_counts())
  in_ampdu = size >= 2
  pos = group.groupby(group).cumcount() + 1

  df["airtime_ampdu"] = df["airtime"].astype(float)
  df["ampdu_id"] = pd.Series(pd.NA, index=df.index, dtype="Int64")
  df["ampdu_pos"] = pd.Series(pd.NA, index=df.index, dtype="Int64")
  if not in_ampdu.any():
    return df
  df.loc[in_ampdu, "ampdu_id"] = pd.factorize(group[in_ampdu])[0] + 1
  df.loc[in_ampdu, "ampdu_pos"] = pos[in_ampdu]

  a = df[in_ampdu]
  sub = pd.Series([ampdu_subframe_len(n, p == s) for n, p, s in
                   zip(a["frame_len"], pos[in_ampdu], size[in_ampdu])], index=a.index)
  psdu = sub.groupby(group[in_ampdu]).transform("sum")
  first = a.groupby(group[in_ampdu]).head(1)  # MCS などはまとまりの中で同じ
  ppdu = {g: airtime_ht(int(psdu[i]), int(r["mcs"]), bool(r["bw40"]), bool(r["short_gi"]),
                        None if pd.isna(r["freq"]) else r["freq"])
          for i, g, (_, r) in zip(first.index, group[first.index], first.iterrows())}
  df.loc[in_ampdu, "airtime_ampdu"] = group[in_ampdu].map(ppdu) * sub / psdu
  return df


# ============================================================
# 1ファイルの解析と集計
# ============================================================

def analyze_file(path, devices, resp_gap=DEFAULT_RESP_GAP):
  """1つのキャプチャファイルを読み、1フレーム1行の表（DataFrame）にして返す

  動作:
    1. パケットを1つずつ読み（PcapReader）、802.11 フレームだけを残す
    2. フレームごとに、RadioTap（電波情報）と 802.11 ヘッダの値、宛先の種類、プロトコル、
       送信時間（calc_airtime）を1行の辞書にする
    3. 表にしてから、次の順に列を足す（後の処理は、前の処理で足した列を使う）
         infer_tx（tx、tx_inferred）→ device → mark_retx（retx、retry_or_retx）
         → group_ampdu（ampdu_id、ampdu_pos、airtime_ampdu）→ estimate_response（airtime_resp_est）
         → assign_channel（mon_ch、bss、bss_ch、ch_match）
         → estimate_capture（capture_rate、capture_rate_tx、capture_src、airtime_corr、airtime_corr_tx）
         → group_exchange（xchg_id）
  引数:
    path: キャプチャファイルのパス（Path）
    devices: 機器対応表（load_devices の戻り値。None なら device はすべて unknown）
    resp_gap: 「直後に続いた」とみなす受信時刻の差の上限（秒）。follows_closely を参照
  戻り値:
    時刻順に並んだフレームの表。802.11 フレームが無ければ空の表
  """
  rows = []

  with PcapReader(str(path)) as reader:
    for p in reader:
      if not p.haslayer(Dot11):
        continue
      d = p[Dot11]
      r = p[RadioTap].fields if p.haslayer(RadioTap) else {}

      flags = int(r.get("Flags") or 0)
      short_preamble = bool(flags & FLAG_SHORT_PREAMBLE)
      bad_fcs = bool(flags & FLAG_BAD_FCS)

      # 先頭だけ保存された（caplen < wirelen）パケットも、エアタイムは元の長さで計算する
      caplen = len(p)
      wirelen = p.wirelen if p.wirelen is not None else caplen

      frame_len = wirelen - r.get("len", 0)
      fcs_added = not (flags & FLAG_FCS)
      if fcs_added:
        frame_len += FCS_LEN

      mcs = r.get("MCS_index")
      bw40 = r.get("MCS_bandwidth") == 1
      short_gi = r.get("guard_interval") == 1
      fec = r.get("FEC_type")       # 0=BCC, 1=LDPC
      stbc = r.get("STBC_streams")  # 0=STBC なし

      rate = r.get("Rate")
      freq = r.get("ChannelFrequency")
      chflags = str(r.get("ChannelFlags"))
      da = destination_address(d)

      # SC の上位12ビットがシーケンス番号、下位4ビットがフラグメント番号。制御フレームには無い
      sc = getattr(d, "SC", None)
      seq = sc >> 4 if sc is not None else None
      frag = sc & 0x0F if sc is not None else None

      tid = p[Dot11QoS].TID if p.haslayer(Dot11QoS) else None
      beacon_int = p[Dot11Beacon].beacon_interval if p.haslayer(Dot11Beacon) else None
      ds_ch = p[Dot11EltDSSSet].channel if d.type == 0 and p.haslayer(Dot11EltDSSSet) else None

      rows.append({
        "file": path.name,
        "time": float(p.time),  # 受信時刻（UNIX時刻・秒）
        "len": len(p),          # パケット全体の長さ（RadioTap込み）
        "caplen": caplen,       # ファイルに保存された長さ（RadioTap込み）
        "wirelen": wirelen,     # 受信した元の長さ（RadioTap込み）
        "frame_len": frame_len, # 802.11 フレームの長さ（FCS込み）
        "fcs_added": fcs_added, # FCS の4バイトを計算で足した
        "bad_fcs": bad_fcs,     # 受信時に FCS が合わなかった
        "type": d.type,         # 0=管理, 1=制御, 2=データ
        "subtype": d.subtype,
        "retry": bool(d.FCfield.retry),     # Retry ビット
        "to_ds": bool(d.FCfield.to_DS),
        "from_ds": bool(d.FCfield.from_DS),
        "pm": bool(d.FCfield.pw_mgt),       # 送信元がこの後スリープに入る
        "seq": seq,             # シーケンス番号（0〜4095）
        "frag": frag,           # フラグメント番号（0〜15）
        "tid": tid,             # QoS の TID（0〜15）。QoS でなければ空欄
        # Duration/ID 欄の値。多くは NAV（マイクロ秒）だが、PS-Poll では AID。最上位ビットが1の値も時間ではない
        "duration_id": d.ID,
        "beacon_int_tu": beacon_int,  # Beacon の送信間隔（TU）。Beacon 以外は空欄
        "src": d.addr2,         # 送信元（addr2）。ACK/CTS には無い
        "dst": d.addr1,         # この区間の受信者（addr1）
        "da": da,               # 本当の宛先（DA）
        "bssid": bss_address(d),
        "ds_ch": ds_ch,           # DS Parameter Set のチャネル（管理フレームだけ）
        "cast": classify_cast(da),               # 本当の宛先（DA）の種類
        "rx_cast": classify_cast(d.addr1),       # この区間の受信者（addr1）の種類
        "proto": classify_proto(p, d),
        "ip_dst": ip_destination(p),
        "device": None,                          # 表を作った後、tx 列から引く
        "rate": rate,                            # 送信速度（Mbps）。HT では空欄
        "mcs": mcs,                              # HT の MCS 番号。HT でなければ空欄
        "bw40": bw40,
        "short_gi": short_gi,
        "fec": fec,                              # エアタイムの計算は BCC 前提
        "stbc": stbc,                            # エアタイムの計算は STBC なし前提
        "short_preamble": short_preamble,
        "freq": freq,                            # 周波数（MHz）
        "rssi": r.get("dBm_AntSignal"),          # 受信信号強度（dBm）
        "mac_ts": r.get("mac_timestamp"),        # TSFT（モニター内部の時計、マイクロ秒）
        "chflags": chflags,                      # 変調方式（CCK、OFDM など）
        "airtime": calc_airtime(frame_len, rate, short_preamble, mcs, bw40, short_gi, freq),
      })

  df = pd.DataFrame(rows)
  if df.empty:
    return df
  df = infer_tx(df, resp_gap)
  df["device"] = [device_name(t, devices) for t in df["tx"]]
  df = mark_retx(df)
  df = group_ampdu(df)
  df = estimate_response(df, resp_gap)
  df = assign_channel(df)
  df = estimate_capture(df)
  df = group_exchange(df, resp_gap)
  return df


# ============================================================
# チャネル（別チャネルの混入）
# ============================================================

def channel_of(freq):
  """周波数（MHz）をチャネル番号に直す

  動作:
    2484MHz は ch14、2412〜2483MHz は (周波数 − 2407) ÷ 5、5000MHz 以上は (周波数 − 5000) ÷ 5。
  戻り値:
    チャネル番号。周波数が空欄か、上のどれにも当てはまらなければ None
  """
  if freq is None or pd.isna(freq):
    return None
  freq = int(freq)
  if freq == 2484:
    return 14
  if 2412 <= freq < 2484:
    return (freq - 2407) // 5
  if freq >= 5000:
    return (freq - 5000) // 5
  return None


def is_unicast_addr(a):
  """ユニキャストの MAC アドレスなら True を返す（空欄・NaN やグループアドレスは False）"""
  return isinstance(a, str) and classify_cast(a) == "unicast"


def mode_map(keys, values):
  """keys の値ごとに、いちばん多く組になっている values の値を返す辞書を作る

  例: keys = [A, A, A, B]、values = [1, 1, 2, 3] → {A: 1, B: 3}
  どちらかが空欄の組は数えない。assign_channel で「BSSID → チャネル」「アドレス → BSSID」を作るのに使う。
  """
  t = pd.DataFrame({"k": keys, "v": values}).dropna()
  if t.empty:
    return {}
  counts = t.value_counts(["k", "v"])  # 多い順なので、各 k の最初の行が最頻値
  counts = counts[~counts.index.get_level_values(0).duplicated()]
  return dict(counts.index.tolist())


def assign_channel(df):
  """フレームの BSS のチャネルを決め、モニターのチャネルと同じかどうかの列を足す

  意味:
    2.4GHz帯ではチャネルが重なるので、モニターは隣のチャネルの電波も受信する
    （この研究では、ch4 のモニターが ch1 の AP の Beacon を記録していた）。
    そのような「別チャネルから混ざったフレーム」を見分けて、占有率とは分けて記録する。
  動作:
    各行の BSS のチャネルを、上から順に、決まったものを使って決める。
      1. その行の DS Parameter Set のチャネル（ds_ch。Beacon、Probe Request/Response など）
      2. その行の BSS（bssid）の Beacon・Probe Response に書かれたチャネル（ファイル内の最頻値）
      3. BSSID の無い行（ACK、CTS など）は、送信元（tx）、無ければ受信者（dst）が属する BSS のチャネル。
         アドレスが属する BSS は、BSSID のある行に出てきた送信元・受信者から決める（最頻値）
    決めたチャネルを、モニターのチャネル（freq から）と比べる。
  引数:
    df: フレームの表（infer_tx の後。tx 列を使う）
  戻り値:
    次の列を足した表
      mon_ch:   モニターのチャネル
      bss:      行の BSS（bssid、無ければアドレスから引いたもの）
      bss_ch:   行の BSS のチャネル。分からなければ空欄
      ch_match: same（bss_ch = mon_ch）/ other（違う。別チャネルから混ざった）/ unknown（bss_ch が分からない）
  """
  mon = df["freq"].map(channel_of).astype(float)
  # BSSID → チャネル（Beacon と Probe Response の送信元 = BSSID）
  adv = (df["type"] == 0) & df["subtype"].isin([SUBTYPE_BEACON, SUBTYPE_PROBE_RESP])
  bss_ch_map = mode_map(df.loc[adv, "src"], df.loc[adv, "ds_ch"])
  # アドレス → BSSID（BSSID のある行の、ユニキャストの送信元と受信者）
  known = df[df["bssid"].notna()]
  addrs = pd.concat([known["src"], known["dst"]], ignore_index=True)
  bssids = pd.concat([known["bssid"], known["bssid"]], ignore_index=True)
  uni = addrs.map(is_unicast_addr)
  addr_bss = mode_map(addrs[uni], bssids[uni])

  bss = df["bssid"].copy()
  for col in ["tx", "dst"]:
    bss = bss.fillna(df[col].map(addr_bss))
  ch = df["ds_ch"].astype(float).fillna(bss.map(bss_ch_map).astype(float))

  match = pd.Series("unknown", index=df.index)
  ok = ch.notna() & mon.notna()
  match[ok & (ch == mon)] = "same"
  match[ok & (ch != mon)] = "other"
  df["mon_ch"] = mon.astype("Int64")
  df["bss"] = bss
  df["bss_ch"] = ch.astype("Int64")
  df["ch_match"] = match
  return df


# ============================================================
# 取りこぼしの補正
# ============================================================

def flow_capture(seq):
  """1つのシーケンス番号の流れから、記録できた番号の数と、送られたはずの番号の数を返す

  動作:
    1. 番号を通し番号に直す（unwrap_seq）
    2. 隣との差が CAPTURE_MAX_STEP を超える所で区間に分ける
       （再接続で番号が戻った所や、長く途切れた所を、取りこぼしと数えないため）
    3. 区間ごとに、送られたはずの数 = 最大 − 最小 + 1、記録できた数 = 異なる番号の数、を出して足す
    同じ番号の再送は1件と数えるので、「番号（MSDU）単位」の取得率のもとになる。
  引数:
    seq: 1つの流れのシーケンス番号（時刻順）
  戻り値:
    (記録できた番号の数, 送られたはずの番号の数)
  """
  u = unwrap_seq(seq.astype(float).reset_index(drop=True))
  seg = (u.diff().abs() > CAPTURE_MAX_STEP).cumsum()
  g = u.groupby(seg)
  return int(g.nunique().sum()), int((g.max() - g.min() + 1).sum())


def transmission_capture(captured, expected, transmissions):
  """1回の送信ごとの取得率 p を、番号（MSDU）単位の記録から見積もる

  意味:
    番号単位の取得率（captured / expected）は、同じ番号の送信を1回でも記録できれば「取れた」と数えるので、
    再送が多い流れでは、記録されなかった送信が隠れて取得率が高め（補正が小さめ）に出る。
    記録された再送の数も使って、1回の送信ごとの取得率を見積もる。
  動作:
    番号ごとに同じ回数 k ずつ送られ、1回ごとに独立に確率 p で記録されるとみなすと、
      記録できた番号の割合 r = captured / expected = 1 − (1 − p)^k
      番号あたりの記録された行の数 c = transmissions / expected = k × p
    なので、k = c / p を入れた 1 − (1 − p)^(c / p) = r を、p について二分法で解く（解は 0 < p ≤ r）。
    再送が記録されていない（c ≤ r）か、r が 1 なら p = r。
    解が無い（再送が一部の番号に偏っていて、このモデルに合わない）時も r を返す。
    実際には再送の回数がばらつき、同じ番号の送信どうしの取りこぼしも連動するので、p は小さめ（補正は大きめ）に出る。
  引数:
    captured: 記録できた番号の数
    expected: 送られたはずの番号の数
    transmissions: 記録された行の数（再送を含む）
  戻り値:
    p（0〜1）。expected が 0 以下なら NaN
  """
  if expected <= 0:
    return float("nan")
  r = captured / expected      # 記録できた番号の割合
  c = transmissions / expected  # 番号あたりの記録された行の数
  if c <= r + 1e-12 or r >= 1.0:
    return r
  f = lambda p: 1.0 - (1.0 - p) ** (c / p) - r
  lo, hi = 1e-6, r
  if f(lo) > 0:  # 解が無い
    return r
  for _ in range(60):
    mid = (lo + hi) / 2
    if f(mid) > 0:
      hi = mid
    else:
      lo = mid
  return (lo + hi) / 2


def estimate_capture(df):
  """モニターの取りこぼしを補正したエアタイム（airtime_corr、airtime_corr_tx）を計算する

  意味:
    モニターは、自分のチャネルのフレームでも一部を取りこぼす（この研究の ch1 では、AP の Beacon の 5〜15%）。
    取りこぼしたフレームは記録された同じ流れのフレームと同じとみなし、記録されたエアタイムを取得率で割り戻す。
  動作:
    ch_match が same の行について、取得率（capture_rate）と、その決め方（capture_src）を次の順に決める。
      flow:   QoS のユニキャストデータ（Null を除く）は、送信元・受信者・TID ごとのシーケンス番号の流れから
              （flow_capture）。Beacon は、送信元ごとのシーケンス番号の流れから。
              送られたはずの番号の数が CAPTURE_MIN_EXPECTED 未満の流れは、ぶれるので使わない
      beacon: 残りの管理フレーム・データフレーム（Probe、Auth、非 QoS のデータ、Null、使えなかった QoS の流れ）は、
              その行の BSS の Beacon の取得率で代える。これらは番号を Beacon などと共有していたり、
              ほかのチャネルで送った Probe Request で番号が進んだりして、番号の飛びがそのまま取りこぼしにならないため
      low:    上で決めた取得率が CAPTURE_MIN_RATE 未満。補正しない（capture_rate 列には値を残す）。
              受信できる限界に近い遠くの送信元で、取りこぼしたフレームが記録されたものと同じとはみなせないため
      none:   補正しない。制御フレーム（記録されなかった応答は airtime_resp_est で別に見積もる）、
              ch_match が same でない行、取得率を決められなかった行
    flow の流れでは、1回の送信ごとの取得率（capture_rate_tx。transmission_capture）も出す。
    ほかの行は capture_rate_tx = capture_rate。
    airtime_corr    = airtime_ampdu ÷ capture_rate     （low・none は割らない）。番号単位なので補正は小さめ
    airtime_corr_tx = airtime_ampdu ÷ capture_rate_tx  （同上）。再送の仮定のため補正は大きめ
    本当の値は airtime_corr と airtime_corr_tx の間にあるとみなす。
  前提と限界:
    - 取りこぼしたフレームの長さ・速度は、記録されたフレームと同じとみなす
    - 流れごとに取得率は1つ（時間による変化は見ない）
    - 流れのフレームを全部取りこぼした場合や、CAPTURE_MAX_STEP を超えるバースト欠損は補正できない
    - Retry ビットから元の送信の取りこぼしを数える方法は使わない。RTS に CTS が返らないと、データは電波に
      出ないまま次の送信に Retry ビットが立つので、Retry=1 だけが記録されても取りこぼしとは限らないため
  引数:
    df: フレームの表（時刻順で、group_ampdu と assign_channel の後であること）
  戻り値:
    capture_rate、capture_rate_tx、capture_src、airtime_corr、airtime_corr_tx の列を足した表
  """
  same = df["ch_match"] == "same"
  has_seq = same & df["seq"].notna() & df["src"].notna()
  is_beacon = (df["type"] == 0) & (df["subtype"] == SUBTYPE_BEACON)
  is_qos_data = ((df["type"] == 2) & df["tid"].notna() & ~df["subtype"].isin([4, 12])
                 & df["dst"].map(is_unicast_addr))

  rate = pd.Series(float("nan"), index=df.index)     # capture_rate（番号単位の取得率）
  rate_tx = pd.Series(float("nan"), index=df.index)  # capture_rate_tx（1回の送信ごとの取得率）
  label = pd.Series("none", index=df.index)          # capture_src（取得率の決め方）

  def apply_flows(mask, keys):
    """mask の行を keys ごとの流れに分け、番号から取得率を決めた流れの行に rate、rate_tx、label を書き込む

    送られたはずの番号の数が CAPTURE_MIN_EXPECTED 未満の流れは書き込まない。
    戻り値: {流れのキー: 番号単位の取得率}（Beacon の取得率を、ほかの行の代わりに使うため）
    """
    out = {}
    for key, g in df[mask].groupby(keys, sort=False):
      captured, expected = flow_capture(g["seq"])
      if expected >= CAPTURE_MIN_EXPECTED:
        rate[g.index] = captured / expected
        rate_tx[g.index] = transmission_capture(captured, expected, len(g))
        label[g.index] = "flow"
        out[key] = captured / expected
    return out

  apply_flows(has_seq & is_qos_data, [df["src"], df["dst"], df["tid"]])
  beacon_rate = apply_flows(has_seq & is_beacon, df["src"])

  # beacon: 残りの管理・データフレームは、BSS の Beacon の取得率で代える
  rest = same & df["type"].isin([0, 2]) & rate.isna()
  proxy = df.loc[rest, "bss"].map(beacon_rate)
  rate[proxy.dropna().index] = proxy.dropna()
  label[proxy.dropna().index] = "beacon"

  low = rate < CAPTURE_MIN_RATE
  label[low] = "low"
  rate_tx = rate_tx.fillna(rate)
  df["capture_rate"] = rate
  df["capture_rate_tx"] = rate_tx
  df["capture_src"] = label
  df["airtime_corr"] = df["airtime_ampdu"] / rate.where(~low).fillna(1.0)
  df["airtime_corr_tx"] = df["airtime_ampdu"] / rate_tx.where(~low).fillna(1.0)
  return df


# ============================================================
# フレーム交換（1回の送信と、その応答の組）
# ============================================================

def sifs_us(freq):
  """SIFS（応答の前の待ち時間、マイクロ秒）を返す。5GHz帯は 16、それ以外（2.4GHz帯、分からない時）は 10"""
  return SIFS_5GHZ_US if freq is not None and pd.notna(freq) and freq >= FREQ_5GHZ_START else SIFS_24GHZ_US


def group_exchange(df, max_gap=DEFAULT_RESP_GAP):
  """フレーム交換（1回の送信と、その応答の組）ごとに番号を付け、xchg_id 列を足す

  意味:
    RTS → CTS → A-MPDU → Block Ack のように、1回の送信に必要な一続きのフレームを1組として扱い、
    組ごとのエアタイム（exchange_table）を出せるようにする。
  動作:
    時刻順に見て、次のどれかに当てはまる行は、1つ前の行と同じフレーム交換に入れる。
      - 同じ A-MPDU の続き（ampdu_id が同じ）。group_ampdu が TSFT で確かめているので、時刻の差は見ない
      - 1つ前の行の直後に続いた（follows_closely）上で、次のどれか
        - 1つ前のフレームへの応答と推定した ACK・CTS（infer_tx で tx_inferred が True）
        - 1つ前のフレームへの Block Ack（送信元・宛先が1つ前の逆）
        - CTS（RTS への応答か CTS-to-self）の後の、CTS の宛先が送るデータ・管理フレーム
    当てはまらない行から、新しいフレーム交換が始まる（番号を1つ進める）。
    例: RTS-CTS-AMPDU、QoSData-ACK。ブロードキャスト（応答なし）は1行で1組。
  引数:
    df: フレームの表（時刻順で、infer_tx と group_ampdu の後であること）
    max_gap: 受信時刻の差の上限（秒）。follows_closely に渡す
  戻り値:
    xchg_id 列（ファイル内で1から）を足した表
  """
  n = len(df)
  if n == 0:
    df["xchg_id"] = pd.Series(dtype="Int64")
    return df
  close = follows_closely(df, max_gap).to_numpy()
  typ = df["type"].to_numpy()
  sub = df["subtype"].to_numpy()
  src = df["src"].to_numpy()
  dst = df["dst"].to_numpy()
  inferred = df["tx_inferred"].eq(True).to_numpy()
  aid = df["ampdu_id"].to_numpy()

  ids = [1]
  cur = 1
  for i in range(1, n):
    j = i - 1
    join = False
    if pd.notna(aid[i]) and pd.notna(aid[j]) and aid[i] == aid[j]:
      join = True  # 同じ A-MPDU の続き（時刻の差は見ない）
    elif close[i]:
      if typ[i] == 1 and sub[i] in (SUBTYPE_ACK, SUBTYPE_CTS) and inferred[i]:
        join = True  # 1つ前への ACK、RTS への CTS
      elif (typ[i] == 1 and sub[i] == SUBTYPE_BA and isinstance(dst[i], str)
            and dst[i] == src[j] and src[i] == dst[j]):
        join = True  # 1つ前への Block Ack
      elif (typ[j] == 1 and sub[j] == SUBTYPE_CTS and typ[i] in (0, 2)
            and isinstance(src[i], str) and src[i] == dst[j]):
        join = True  # CTS で予約した送信元のデータ
    if not join:
      cur += 1
    ids.append(cur)
  df["xchg_id"] = pd.Series(ids, index=df.index, dtype="Int64")
  return df


def exchange_table(df):
  """フレーム交換ごとのエアタイムの表を作る（1行 = 1つのフレーム交換）

  動作:
    xchg_id（group_exchange）ごとにまとめる。交換の性質（送信元、種類、宛先の種類、速度など）は
    「主なフレーム」= 最初の管理・データフレーム（無い交換は最初のフレーム）から取る。
    RTS を取りこぼした CTS-AMPDU などでも、データを送った機器が送信元になる。
  引数:
    df: analyze_file の戻り値（xchg_id、airtime_ampdu、airtime_resp_est、capture_rate などの列があること）
  戻り値:
    次の列の表。df が空なら空の表
      file, xchg_id, time（最初のフレームの時刻）
      tx, device:    主なフレームの送信元（tx）と機器名
      kind:          主なフレームの種類（FRAME_KIND の名前。無い組み合わせは "type/subtype"）
      pattern:       フレームの並び（例: RTS-CTS-AMPDU、QoSData-ACK、Beacon）。A-MPDU は AMPDU で1つ
      cast, rx_cast, proto, rate, mcs, ch_match: 主なフレームの値
      retry_or_retx: 交換の中に再送のフレームがあれば True
      frames:        行数。ppdus: 送信の回数（A-MPDU は1回）
      airtime_us:    記録されたフレームのエアタイム（airtime_ampdu）の合計
      resp_est_us:   記録されていない応答（ACK、Block Ack）の推定（airtime_resp_est の合計。上限値）
      sifs_us:       送信の間の SIFS の合計（推定した応答の前の SIFS も含む）
      total_us:      airtime_us + resp_est_us + sifs_us（DIFS・バックオフは含まない）
      capture_rate, weight: 主なフレームの取得率と、その逆数（空欄、または CAPTURE_MIN_RATE 未満なら 1）。
                     取りこぼした交換も含めた合計は、total_us × weight の合計で見積もる（小さめの補正）
      capture_rate_tx, weight_tx: 1回の送信ごとの取得率と、その逆数（大きめの補正。estimate_capture を参照）
  """
  if df.empty:
    return pd.DataFrame()
  d = df.copy()
  if "capture_rate_tx" not in d.columns:  # この列が無い古い表のため
    d["capture_rate_tx"] = d["capture_rate"]
  d["_kind"] = [FRAME_KIND.get((t, s), f"{t}/{s}") for t, s in zip(d["type"], d["subtype"])]
  # A-MPDU の2個目以降は、pattern と送信の回数に数えない
  d["_ppdu"] = ~(d["ampdu_id"].notna() & (d["ampdu_pos"].fillna(1) > 1))
  d["_token"] = d["_kind"].where(d["ampdu_id"].isna(), "AMPDU")
  d["_main"] = d["type"].isin([0, 2])
  d["_resp"] = d["airtime_resp_est"].fillna(0.0)
  d["_sifs"] = [sifs_us(f) for f in d["freq"]]

  g = d.groupby("xchg_id", sort=True)
  first = g.head(1).set_index("xchg_id")
  # 主なフレームは行ごと選ぶ（列ごとに空欄を埋めると、HT の空欄の rate に RTS の rate が入るため）
  main = d[d["_main"]].groupby("xchg_id").head(1).set_index("xchg_id")
  missing_main = first.index.difference(main.index)
  if len(missing_main):
    main = pd.concat([main, first.loc[missing_main]]).reindex(first.index)
  else:
    main = main.reindex(first.index)

  out = pd.DataFrame({
    "file": first["file"],
    "time": first["time"],
    "tx": main["tx"],
    "device": main["device"],
    "kind": main["_kind"],
    "pattern": d[d["_ppdu"]].groupby("xchg_id")["_token"].agg("-".join),
    "cast": main["cast"],
    "rx_cast": main["rx_cast"],
    "proto": main["proto"],
    "rate": main["rate"],
    "mcs": main["mcs"],
    "ch_match": main["ch_match"],
    "retry_or_retx": g["retry_or_retx"].any(),
    "frames": g.size(),
    "ppdus": g["_ppdu"].sum(),
    "airtime_us": g["airtime_ampdu"].sum(),
    "resp_est_us": g["_resp"].sum(),
  })
  sifs = first["_sifs"]
  gaps = out["ppdus"] - 1 + (out["resp_est_us"] > 0).astype(int)
  out["sifs_us"] = gaps * sifs
  out["total_us"] = out["airtime_us"] + out["resp_est_us"] + out["sifs_us"]
  out["capture_rate"] = main["capture_rate"]
  # low（CAPTURE_MIN_RATE 未満）の送信元は補正しない（weight = 1）
  valid_rate = out["capture_rate"].where(out["capture_rate"] >= CAPTURE_MIN_RATE)
  out["weight"] = 1.0 / valid_rate.fillna(1.0)
  out["capture_rate_tx"] = main["capture_rate_tx"]
  out["weight_tx"] = 1.0 / out["capture_rate_tx"].where(valid_rate.notna()).fillna(1.0)
  return out.reset_index()


def report_capture(df):
  """取りこぼしの補正と、別チャネルから混ざったフレームの量を画面に表示する

  表示: 同じチャネルのフレーム全体と自分の機器について「補正前の秒数 → 補正後の秒数（小さめ〜大きめ）」と
    取得率の決め方ごとの件数。ch_match が other / unknown の件数と秒数。
  """
  same = df["ch_match"] == "same"
  own = ~df["device"].isin(NOT_OWN_DEVICES)
  for label, sel in [("同じチャネルのフレーム", same), ("うち自分の機器", same & own)]:
    if label.startswith("うち") and not sel.any():
      continue
    before = df.loc[sel, "airtime_ampdu"].sum() / 1e6
    after = df.loc[sel, "airtime_corr"].sum() / 1e6
    after_tx = df.loc[sel, "airtime_corr_tx"].sum() / 1e6
    kinds = df.loc[sel, "capture_src"].value_counts().to_dict()
    print(f"  取りこぼしの補正（{label}）: {before:.3f}秒 → {after:.3f}〜{after_tx:.3f}秒"
          f"（取得率の決め方 flow {kinds.get('flow', 0)}件、beacon {kinds.get('beacon', 0)}件、"
          f"低すぎて補正なし {kinds.get('low', 0)}件、補正なし {kinds.get('none', 0)}件）")
  for m in ["other", "unknown"]:
    sel = df["ch_match"] == m
    if sel.any():
      print(f"  チャネル {m}: {int(sel.sum())}件、{df.loc[sel, 'airtime_ampdu'].sum() / 1e6:.3f}秒")


def phy_rate(mcs, bw40, short_gi, rate):
  """フレームの送信速度（Mbps）を返す

  動作:
    HT（mcs あり）は、1シンボルのビット数（ht_bits_per_symbol）÷ 1シンボルの時間（ショートGI 3.6µs、ロングGI 4µs）。
    それ以外は rate 列の値。
  戻り値:
    速度（Mbps）。分からなければ NaN
  """
  if pd.notna(mcs):
    bits = ht_bits_per_symbol(int(mcs), bool(bw40))
    if bits is None:
      return float("nan")
    # short_gi は空欄（NaN）のことがあり、bool(NaN) は True になるので == で比べる
    sgi = short_gi == True  # noqa: E712
    return bits / (3.6 if sgi else 4.0)
  return float(rate) if pd.notna(rate) else float("nan")


def fallback_response_rate(data_rate):
  """応答（ACK、Block Ack）のレートを記録から決められない時に使う、規格の必須レートを返す

  動作:
    応答を求めたフレームの速度が CCK（1/2/5.5/11）なら CCK の必須レート（MANDATORY_CCK）、
    それ以外（OFDM、HT）なら OFDM の必須レート（MANDATORY_OFDM）から、data_rate 以下でいちばん速いものを選ぶ。
    当てはまるものが無ければ、表のいちばん遅いレート。プリアンブルはロングとする（記録された応答はすべてロングだった）。
  引数:
    data_rate: 応答を求めたフレームの速度（Mbps）
  戻り値:
    (レート（Mbps）, ショートプリアンブルなら True)
  """
  table = MANDATORY_CCK if data_rate in CCK_RATES else MANDATORY_OFDM
  usable = [r for r in table if r <= data_rate + 1e-9]
  return (usable[-1] if usable else table[0]), False


def response_rate_map(df, rates):
  """記録された応答から、応答した機器と速度の組み合わせごとの応答のレートを調べる

  意味:
    応答のレートの決め方は機器によって違う（39Mbps の HT に対して、AP は 36Mbps、Pi は 24Mbps で応えていた）ので、
    記録されていない応答の推定（estimate_response）では、同じ機器が実際に使ったレートを使う。
  動作:
    1. 送信元を推定できた ACK と、RTS に応えた CTS（tx_inferred が True、念のため tx != dst）を集める
    2. 応答を求めたフレームは、その直前の行とし、その速度（rates）を小数1桁に丸める
    3. (応答した機器, 応答を求めたフレームの速度) ごとに、いちばん多いレートとプリアンブルを選ぶ
  引数:
    df: フレームの表（infer_tx の後）
    rates: 各行の送信速度（phy_rate の値。df と同じ index）
  戻り値:
    {(応答した機器, 応答を求めたフレームの速度): (レート, ショートプリアンブルなら True)}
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
  """記録されていない応答フレーム（Block Ack、ACK）のエアタイムを推定し、airtime_resp_est 列を足す

  意味:
    モニターは応答フレームを記録できないことが多い（この研究では Block Ack が0件、ACK も一部だけ）。
    記録されなかった応答はどのエアタイムの列にも入らないので、応答を求めるフレームごとに1回分を推定する。
    合計に足すかどうかは使う側で決める（exchange_table では足す）。
  動作:
    1. 対象: A-MPDU の最後のサブフレームの行（Block Ack 1回分、BA_LEN バイト）と、
       まとめずに送ったユニキャストのデータフレーム（ACK 1回分、ACK_LEN バイト）
    2. 直後に応答（推定済みの ACK か、送信元・宛先が逆の Block Ack）が記録されていれば 0
       （その応答は記録された行のエアタイムに入っている。「直後」は follows_closely で判定）
    3. それ以外は、応答のレートを (宛先, このフレームの速度) の組み合わせで response_rate_map から引き、
       無ければ規格の必須レート（fallback_response_rate）を使って、応答1回分の送信時間を計算する
    対象外の行は空欄。
  前提と限界:
    応答が必ず返ったとみなす（受信に失敗して応答が無かった送信も数えるので、上限値）。
    SIFS は含まない。ユニキャストの管理フレーム（Action など）への ACK は対象外。
  引数:
    df: フレームの表（時刻順で、infer_tx と group_ampdu の後であること）
    max_gap: 受信時刻の差の上限（秒）。follows_closely に渡す
  戻り値:
    airtime_resp_est 列（マイクロ秒）を足した表
  """
  rates = pd.Series([phy_rate(m, b, g, r) for m, b, g, r in
                     zip(df["mcs"], df["bw40"], df["short_gi"], df["rate"])], index=df.index)
  rate_map = response_rate_map(df, rates)

  nxt = df.shift(-1)
  near = follows_closely(df, max_gap).shift(-1, fill_value=False).astype(bool)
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
  """A-MPDU と推定したまとまりの数と、まとまり単位にしたことによるエアタイム合計の変化を画面に表示する"""
  n = df["ampdu_id"].nunique()
  if n == 0:
    return
  rows = int(df["ampdu_id"].notna().sum())
  before = df["airtime"].sum() / 1e6
  after = df["airtime_ampdu"].sum() / 1e6
  print(f"  A-MPDU と推定: {n}個（サブフレーム {rows}行）。"
        f"エアタイム合計 {before:.3f}秒 → まとまり単位 {after:.3f}秒")


def report_tx(df):
  """ACK/CTS のうち、送信元を推定できた割合を画面に表示する

  推定できない ACK/CTS は、応答の元のフレーム（データや RTS など）をモニターが取りこぼしたか、
  CTS-to-self である可能性が高い。そのため、この割合はモニターの取りこぼしの目安にもなる。
  """
  is_ack = (df["type"] == 1) & (df["subtype"] == SUBTYPE_ACK)
  is_cts = (df["type"] == 1) & (df["subtype"] == SUBTYPE_CTS)
  resp = is_ack | is_cts
  if not resp.any():
    return
  ok = df["tx_inferred"]
  print(f"  ACK/CTS の送信元を推定: {int((resp & ok).sum())}/{int(resp.sum())}件"
        f"（{(resp & ok).sum() / resp.sum() * 100:.1f}%。"
        f"ACK {int((is_ack & ok).sum())}/{int(is_ack.sum())}、"
        f"CTS {int((is_cts & ok).sum())}/{int(is_cts.sum())}）")


def report_missing(df):
  """エアタイムを計算できなかったフレームの件数と、type・subtype・変調方式ごとの内訳を画面に表示する

  これらは集計の合計から外れるので、多い時は計算方式（VHT など）の追加が必要になる。
  """
  missing = df[df["airtime"].isna()]
  if missing.empty:
    return
  print(f"  エアタイムを計算できないフレーム: {len(missing)}件（集計から外れます）")
  # dropna=False: 空欄も1つの分類として数える
  print(missing.groupby(["type", "subtype", "chflags"], dropna=False).size().to_string())


def summarize(df, key):
  """1ファイル分のフレームの表を、key 列の値（切り口）ごとに集計する

  動作:
    key 列の値ごとに、フレーム数・エアタイムの合計・RSSI を出し、エアタイムを観測時間で割って占有率にする。
      観測時間 = そのファイルの最初と最後のフレームの時刻差（秒）
      占有率   = その分類のエアタイム合計 ÷ 観測時間
    key が空欄の行も、空欄という1つの分類として残す（消えると占有率の合計が全体より小さくなるため）。
    rssi が 0 の行は記録されていない（A-MPDU の2個目以降など）とみなして、RSSI の平均・中央値から除く。
  引数:
    df: 1ファイル分のフレームの表（analyze_file の戻り値）
    key: 集計の切り口の列名（type、cast、device など）
  戻り値:
    次の列の表（1行 = 1つの分類）
      file, duration_s（観測時間）, <key>, frames, missing（エアタイムを計算できなかった数）,
      airtime_us, airtime_s, occupancy（airtime 列から）,
      airtime_ampdu_us, occupancy_ampdu（A-MPDU をまとまり単位で計算した airtime_ampdu 列から）,
      rssi_mean, rssi_median,
      airtime_corr_us, occupancy_corr（取りこぼしを補正した airtime_corr 列から。小さめの補正）,
      airtime_corr_tx_us, occupancy_corr_tx（airtime_corr_tx 列から。大きめの補正）
  """
  duration = df["time"].max() - df["time"].min()
  df = df.assign(_rssi=df["rssi"].mask(df["rssi"] == RSSI_MISSING))

  # dropna=False: key が空欄の行も1つの分類として残す（消えると占有率の合計が全体より小さくなる）
  table = df.groupby(key, dropna=False).agg(
    frames=("airtime", "size"),
    missing=("airtime", lambda x: int(x.isna().sum())),
    airtime_us=("airtime", "sum"),
    airtime_ampdu_us=("airtime_ampdu", "sum"),
    rssi_mean=("_rssi", "mean"),
    rssi_median=("_rssi", "median"),
    airtime_corr_us=("airtime_corr", "sum"),
    airtime_corr_tx_us=("airtime_corr_tx", "sum"),
  ).reset_index()

  table["airtime_s"] = table["airtime_us"] / 1e6
  # 観測時間が 0（フレームが1つだけ等）なら、占有率は空欄
  table["occupancy"] = table["airtime_s"] / duration if duration > 0 else float("nan")
  table["occupancy_ampdu"] = table["airtime_ampdu_us"] / 1e6 / duration if duration > 0 else float("nan")
  table["occupancy_corr"] = table["airtime_corr_us"] / 1e6 / duration if duration > 0 else float("nan")
  table["occupancy_corr_tx"] = table["airtime_corr_tx_us"] / 1e6 / duration if duration > 0 else float("nan")
  table.insert(0, "file", df["file"].iloc[0])
  table.insert(1, "duration_s", duration)
  # 基本の列（airtime から）を前に、A-MPDU・RSSI・補正の列を後ろに並べる
  old = ["file", "duration_s", key, "frames", "missing", "airtime_us", "airtime_s", "occupancy"]
  new = ["airtime_ampdu_us", "occupancy_ampdu", "rssi_mean", "rssi_median", "airtime_corr_us", "occupancy_corr",
         "airtime_corr_tx_us", "occupancy_corr_tx"]
  return table[old + new]


def beacon_capture(df):
  """Beacon の送信元ごとに、モニターの取得率（記録できた割合）を2つの方法で推定する

  動作:
    方法1（シーケンス番号）: Beacon の番号は1ずつ増えるので、番号の飛びの分だけ取りこぼしたとみなす。
      直前と同じ番号（再送や重複受信）は1件にまとめ、番号の一周（4096）は差を 4096 で割った余りで扱う。
      取得率 = 記録できた番号の数 ÷（記録できた番号の数 + 取りこぼし件数）
    方法2（送信間隔）: 最初と最後の Beacon の時刻差 ÷ Beacon 間隔 + 1 を、送られたはずの件数とする。
      Beacon 間隔は、その送信元の Beacon に書かれた値（beacon_int_tu）の最頻値。
    2つが大きく食い違う時は、番号の付け方が想定と違う（ドライバの仕様など）可能性がある。
  引数:
    df: 1ファイル分のフレームの表
  戻り値:
    1行 = 1つの送信元の表（列: file, src, device, beacon_int_tu, beacons, unique_seq, lost_by_seq,
    rate_by_seq, expected_by_interval, rate_by_interval）
  """
  beacons = df[(df["type"] == 0) & (df["subtype"] == 8) & df["seq"].notna()]
  rows = []
  for src, g in beacons.groupby("src"):
    g = g.sort_values("time")
    seqs = g["seq"].astype(int)
    # 直前と同じ番号（再送や重複受信）は1件にまとめる
    unique = seqs[seqs != seqs.shift()]
    # 4096 で割った余りにして、一周をまたいだ差も正しく出す
    steps = unique.diff().dropna() % SEQ_MODULO
    lost = int((steps - 1).clip(lower=0).sum())  # 差が1なら取りこぼし0、差が3なら2件
    received = len(unique)

    intervals = g["beacon_int_tu"].dropna()
    interval_tu = int(intervals.mode().iloc[0]) if not intervals.empty else None
    span = g["time"].iloc[-1] - g["time"].iloc[0]
    if interval_tu:
      expected = round(span / (interval_tu * TU_S)) + 1
    else:
      expected = None

    rows.append({
      "file": df["file"].iloc[0],
      "src": src,
      "device": g["device"].iloc[0],
      "beacon_int_tu": interval_tu,          # Beacon に書かれた送信間隔（TU）の最頻値
      "beacons": len(g),                     # 記録した Beacon の件数（重複込み）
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
  """コマンドラインの指定（入力フォルダ、出力先、機器対応表、集計の切り口など）を読んで返す"""
  parser = argparse.ArgumentParser()
  parser.add_argument("input_dir", help="キャプチャファイルが入っているフォルダ")
  parser.add_argument("-o", "--output", default="out", help="CSVの保存先フォルダ（既定: out）")
  parser.add_argument("--devices", help="MACアドレスと機器名の対応表CSV（列: mac, name）")
  parser.add_argument("--group-by", default=",".join(DEFAULT_GROUP_KEYS),
                      help=f"集計の切り口（フレームの表の列名、カンマ区切り。既定: {','.join(DEFAULT_GROUP_KEYS)}）")
  parser.add_argument("--no-all", action="store_true", help="all.csv を作らない")
  parser.add_argument("--resp-gap", type=float, default=DEFAULT_RESP_GAP,
                      help=f"ACK/CTS を直前のフレームへの応答とみなす時刻差の上限（秒。既定: {DEFAULT_RESP_GAP}）")
  return parser.parse_args()


def main():
  """フォルダ内のキャプチャをすべて解析し、CSV を出力フォルダに保存する

  動作:
    1. 引数を読み、出力フォルダと機器対応表を準備する
    2. 入力フォルダの .pcapng / .pcap を名前順に1つずつ解析し（analyze_file）、
       1フレーム1行の表を <ファイル名>.csv に保存して、取りこぼしなどの情報を画面に表示する
    3. ファイルごとに、切り口ごとの集計（summarize）、Beacon の取得率（beacon_capture）、
       フレーム交換の表（exchange_table）を作る。合計の二重計上を避けるため、集計はファイルごとに行う
    4. 全ファイル分をつないで、summary_<列名>.csv、beacon_capture.csv、exchanges.csv
       （と、--no-all でなければ all.csv）に保存する
  """
  args = parse_args()
  input_dir = Path(args.input_dir)
  output_dir = Path(args.output)
  output_dir.mkdir(parents=True, exist_ok=True)
  devices = load_devices(args.devices)
  group_keys = [k.strip() for k in args.group_by.split(",") if k.strip()]

  files = sorted(list(input_dir.glob("*.pcapng")) + list(input_dir.glob("*.pcap")))
  if not files:
    print("キャプチャファイルが見つかりません:", input_dir)
    return

  frames = []  # all.csv 用（--no-all なら使わない）
  summaries = {key: [] for key in group_keys}
  captures = []
  exchanges = []
  analyzed = 0
  for path in files:
    print("解析中:", path.name)
    df = analyze_file(path, devices, args.resp_gap)
    if df.empty:
      print("  Wi-Fiフレームがありません。飛ばします")
      continue
    # 切り口が表に無い列名（打ち間違いなど）なら止める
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
    report_capture(df)
    truncated = int((df["caplen"] < df["wirelen"]).sum())
    if truncated:
      print(f"  切り詰められたフレーム: {truncated}件（エアタイムは元の長さで計算しています）")
    wds = int((df["to_ds"] & df["from_ds"]).sum())
    if wds:
      print(f"  WDS（ToDS=1, FromDS=1）のフレーム: {wds}件")
    captures.append(beacon_capture(df))
    exchanges.append(exchange_table(df))
    for key in group_keys:
      summaries[key].append(summarize(df, key))
    if not args.no_all:
      frames.append(df)

  if analyzed == 0:
    print("解析できるファイルがありませんでした")
    return

  if not args.no_all:
    pd.concat(frames, ignore_index=True).to_csv(output_dir / "all.csv", index=False)
  for key in group_keys:
    pd.concat(summaries[key], ignore_index=True).to_csv(output_dir / f"summary_{key}.csv", index=False)
  pd.concat(captures, ignore_index=True).to_csv(output_dir / "beacon_capture.csv", index=False)
  pd.concat(exchanges, ignore_index=True).to_csv(output_dir / "exchanges.csv", index=False)

  print("保存しました:", output_dir)


if __name__ == "__main__":
  main()
