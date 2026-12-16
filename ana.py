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
from scapy.all import PcapReader, Dot11, Dot11Beacon, Dot11QoS, RadioTap, Dot11EltDSSSet, ARP, EAPOL, ICMP, IP, IPv6, TCP, UDP


# 設定値

FLAG_SHORT_PREAMBLE = 0x02  
FLAG_FCS = 0x10             
FLAG_BAD_FCS = 0x40         
FCS_LEN = 4                 

SIGNAL_EXTENSION_US = 6 #OFDM系信号拡張(μ)
FREQ_5GHZ_START = 3000  #5GHz帯下限(MHz)

BROADCAST = "ff:ff:ff:ff:ff:ff"

NOT_OWN_DEVICES = {"external", "no_src", "unknown"}
DEFAULT_GROUP_KEYS = ["type", "cast", "device", "retry", "retry_or_retx", "proto", "ch_match"]

TU_S = 1024e-6     # 1Time Unitの長さ
SEQ_MODULO = 4096  # シーケンス番号

SUBTYPE_RTS = 11
SUBTYPE_CTS = 12
SUBTYPE_ACK = 13
SUBTYPE_BA = 9    # Block Ack
SUBTYPE_BAR = 8   # Block Ack Request

SUBTYPE_PROBE_REQ = 4
SUBTYPE_PROBE_RESP = 5
SUBTYPE_BEACON = 8

FRAME_KIND = {
  (0, 0): "AssocReq", (0, 1): "AssocResp", (0, 2): "ReassocReq", (0, 3): "ReassocResp",
  (0, 4): "ProbeReq", (0, 5): "ProbeResp", (0, 8): "Beacon", (0, 10): "Disassoc",
  (0, 11): "Auth", (0, 12): "Deauth", (0, 13): "Action", (0, 14): "ActionNoAck",
  (1, 2): "Trigger", (1, 4): "BFRPoll", (1, 5): "NDPA", (1, 7): "CtrlWrapper",
  (1, 8): "BAR", (1, 9): "BA", (1, 10): "PSPoll", (1, 11): "RTS", (1, 12): "CTS", (1, 13): "ACK",
  (1, 14): "CFEnd", (1, 15): "CFEndAck",
  (2, 0): "Data", (2, 4): "Null", (2, 8): "QoSData", (2, 12): "QoSNull",
}

#μs
SIFS_24GHZ_US = 10
SIFS_5GHZ_US = 16

CAPTURE_MAX_STEP = 64      
CAPTURE_MIN_EXPECTED = 20  
CAPTURE_MIN_RATE = 0.5     

ACK_LEN = 14  
BA_LEN = 32   

MANDATORY_CCK = [1.0, 2.0, 5.5, 11.0]
MANDATORY_OFDM = [6.0, 12.0, 24.0]

RETX_WINDOW_S = 1.0 #再送判断基準

DEFAULT_RESP_GAP = 0.002

#通信が続いたとみなす範囲
RESP_TSFT_MIN_US = -250
RESP_TSFT_MAX_US = 300
TSFT_SERIES_JUMP_US = 1000000

UDP_PORT_NAMES = {
  5353: "mDNS",
  67: "DHCP", 68: "DHCP",
  5355: "LLMNR",
  1900: "SSDP",
  137: "NetBIOS", 138: "NetBIOS",
  123: "NTP",
  53: "DNS",
}

CCK_RATES = {1.0, 2.0, 5.5, 11.0}

HT_BITS_20MHZ = [26, 52, 78, 104, 156, 208, 234, 260]
HT_BITS_40MHZ = [54, 108, 162, 216, 324, 432, 486, 540]

HT_LTF_COUNT = {1: 1, 2: 2, 3: 4, 4: 4}

AMPDU_DELIMITER = 4    # サブフレームの先頭
AMPDU_ALIGN = 4        # サブフレームパディング
AMPDU_SEQ_WINDOW = 64 
AMPDU_TSFT_TOL_US = 16

RSSI_MISSING = 0

#エアタイムの計算（すべてマイクロ秒）>


def airtime_cck(frame_len, rate, short_preamble):
  if short_preamble and rate != 1.0:
    header = 96   
  else:
    header = 192 
  return header + math.ceil(frame_len * 8 / rate)


def signal_extension(freq):
  if freq is not None and freq >= FREQ_5GHZ_START:
    return 0
  return SIGNAL_EXTENSION_US


def airtime_ofdm(frame_len, rate, freq):
  bits_per_symbol = rate * 4
  n_sym = math.ceil((16 + 8 * frame_len + 6) / bits_per_symbol)
  return 20 + n_sym * 4 + signal_extension(freq)


def ht_bits_per_symbol(mcs, bw40):
  if mcs is None or not 0 <= mcs <= 31:
    return None
  streams = mcs // 8 + 1
  table = HT_BITS_40MHZ if bw40 else HT_BITS_20MHZ
  return table[mcs % 8] * streams


def airtime_ht(frame_len, mcs, bw40, short_gi, freq):
  bits_per_symbol = ht_bits_per_symbol(mcs, bw40)
  if bits_per_symbol is None:
    return None
  streams = mcs // 8 + 1
  preamble = 8 + 8 + 4 + 8 + 4 + 4 * HT_LTF_COUNT[streams]

  n_sym = math.ceil((16 + 8 * frame_len + 6) / bits_per_symbol)
  if short_gi:
    data_time = 4 * ((n_sym * 9 + 9) // 10)
  else:
    data_time = n_sym * 4

  return preamble + data_time + signal_extension(freq)


def calc_airtime(frame_len, rate, short_preamble, mcs, bw40, short_gi, freq):
  if frame_len is None:
    return None
  if mcs is not None:
    return airtime_ht(frame_len, mcs, bw40, short_gi, freq)
  if rate is None:
    return None
  if rate in CCK_RATES:
    return airtime_cck(frame_len, rate, short_preamble)
  return airtime_ofdm(frame_len, rate, freq)


#分類>

def classify_cast(dst):
  if dst is None:
    return "unknown"
  dst = dst.lower()
  if dst == BROADCAST:
    return "broadcast"
  first_octet = int(dst.split(":")[0], 16)
  if first_octet & 1:
    return "multicast"
  return "unicast"


def destination_address(d):
  if d.type == 2 and d.FCfield.to_DS:
    return d.addr3
  return d.addr1


def bss_address(d):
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
  if p.haslayer(IP):
    return p[IP].dst
  if p.haslayer(IPv6):
    return p[IPv6].dst
  return None


def load_devices(path):
  if path is None:
    return None
  table = pd.read_csv(path, dtype=str, comment="#")
  return {mac.strip().lower(): name.strip() for mac, name in zip(table["mac"], table["name"])}


def device_name(src, devices):
  if devices is None:
    return "unknown"
  if not isinstance(src, str):
    return "no_src"
  return devices.get(src.lower(), "external")


def follows_closely(df, max_gap=DEFAULT_RESP_GAP):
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
  step = seq.diff().fillna(0)
  step = (step + SEQ_MODULO // 2) % SEQ_MODULO - SEQ_MODULO // 2
  return seq.iloc[0] + step.cumsum() if len(seq) else seq


def mark_retx(df, window=RETX_WINDOW_S):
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
  n = AMPDU_DELIMITER + frame_len
  if not last:
    n += (-n) % AMPDU_ALIGN
  return n


def group_ampdu(df, tol=AMPDU_TSFT_TOL_US):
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


# 1ファイルの解析と集計

def analyze_file(path, devices, resp_gap=DEFAULT_RESP_GAP):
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
  return isinstance(a, str) and classify_cast(a) == "unicast"


def mode_map(keys, values):
  t = pd.DataFrame({"k": keys, "v": values}).dropna()
  if t.empty:
    return {}
  counts = t.value_counts(["k", "v"])  # 多い順なので、各 k の最初の行が最頻値
  counts = counts[~counts.index.get_level_values(0).duplicated()]
  return dict(counts.index.tolist())


def assign_channel(df):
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
  u = unwrap_seq(seq.astype(float).reset_index(drop=True))
  seg = (u.diff().abs() > CAPTURE_MAX_STEP).cumsum()
  g = u.groupby(seg)
  return int(g.nunique().sum()), int((g.max() - g.min() + 1).sum())


def transmission_capture(captured, expected, transmissions):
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
  same = df["ch_match"] == "same"
  has_seq = same & df["seq"].notna() & df["src"].notna()
  is_beacon = (df["type"] == 0) & (df["subtype"] == SUBTYPE_BEACON)
  is_qos_data = ((df["type"] == 2) & df["tid"].notna() & ~df["subtype"].isin([4, 12])
                 & df["dst"].map(is_unicast_addr))

  rate = pd.Series(float("nan"), index=df.index)     # capture_rate（番号単位の取得率）
  rate_tx = pd.Series(float("nan"), index=df.index)  # capture_rate_tx（1回の送信ごとの取得率）
  label = pd.Series("none", index=df.index)          # capture_src（取得率の決め方）

  def apply_flows(mask, keys):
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
  return SIFS_5GHZ_US if freq is not None and pd.notna(freq) and freq >= FREQ_5GHZ_START else SIFS_24GHZ_US


def group_exchange(df, max_gap=DEFAULT_RESP_GAP):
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
  if pd.notna(mcs):
    bits = ht_bits_per_symbol(int(mcs), bool(bw40))
    if bits is None:
      return float("nan")
    # short_gi は空欄（NaN）のことがあり、bool(NaN) は True になるので == で比べる
    sgi = short_gi == True  # noqa: E712
    return bits / (3.6 if sgi else 4.0)
  return float(rate) if pd.notna(rate) else float("nan")


def fallback_response_rate(data_rate):
  table = MANDATORY_CCK if data_rate in CCK_RATES else MANDATORY_OFDM
  usable = [r for r in table if r <= data_rate + 1e-9]
  return (usable[-1] if usable else table[0]), False


def response_rate_map(df, rates):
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
  n = df["ampdu_id"].nunique()
  if n == 0:
    return
  rows = int(df["ampdu_id"].notna().sum())
  before = df["airtime"].sum() / 1e6
  after = df["airtime_ampdu"].sum() / 1e6
  print(f"  A-MPDU と推定: {n}個（サブフレーム {rows}行）。"
        f"エアタイム合計 {before:.3f}秒 → まとまり単位 {after:.3f}秒")


def report_tx(df):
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
  missing = df[df["airtime"].isna()]
  if missing.empty:
    return
  print(f"  エアタイムを計算できないフレーム: {len(missing)}件（集計から外れます）")
  # dropna=False: 空欄も1つの分類として数える
  print(missing.groupby(["type", "subtype", "chflags"], dropna=False).size().to_string())


def summarize(df, key):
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
