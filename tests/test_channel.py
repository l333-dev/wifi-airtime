"""assign_channel（フレームの BSS のチャネルと、モニターのチャネルとの比較）のテスト"""

import pandas as pd

import ana

AP1 = "00:00:00:00:00:01"   # ch1 の AP
AP6 = "00:00:00:00:00:06"   # ch6 の AP
STA = "00:00:00:00:00:0b"   # AP1 につながる STA
BCAST = "ff:ff:ff:ff:ff:ff"


def row(type_, subtype, src, dst, bssid=None, ds_ch=None, tx=None, freq=2412):
  return {"type": type_, "subtype": subtype, "src": src, "dst": dst, "tx": tx if tx is not None else src,
          "bssid": bssid, "ds_ch": ds_ch, "freq": freq}


def test_channel_of():
  assert ana.channel_of(2412) == 1
  assert ana.channel_of(2437) == 6
  assert ana.channel_of(2484) == 14
  assert ana.channel_of(5180) == 36
  assert ana.channel_of(None) is None


def test_same_other_unknown():
  df = pd.DataFrame([
    row(0, 8, AP1, BCAST, bssid=AP1, ds_ch=1),     # ch1 の Beacon → same
    row(0, 8, AP6, BCAST, bssid=AP6, ds_ch=6),     # ch6 の Beacon（隣から混ざった）→ other
    row(2, 8, STA, AP1, bssid=AP1),                # AP1 の BSS のデータ → Beacon のチャネル（1）→ same
    row(1, 13, None, STA, tx=AP1),                 # ACK: tx（AP1）の BSS → same
    row(2, 8, "00:00:00:00:00:99", "00:00:00:00:00:98", bssid="00:00:00:00:00:97"),  # Beacon の無い BSS → unknown
    row(0, 4, STA, BCAST, ds_ch=6),                # ch6 で送った Probe Request（DS Parameter Set が 6）→ other
  ])
  out = ana.assign_channel(df)
  assert list(out["ch_match"]) == ["same", "other", "same", "same", "unknown", "other"]
  assert list(out["bss_ch"][:4]) == [1, 6, 1, 1]
  assert out.loc[3, "bss"] == AP1
  assert (out["mon_ch"] == 1).all()


def test_ack_without_tx_uses_dst():
  # 送信元を推定できなかった ACK は、受信者（dst）の BSS から決める
  df = pd.DataFrame([
    row(0, 8, AP1, BCAST, bssid=AP1, ds_ch=1),
    row(2, 8, AP1, STA, bssid=AP1),
    row(1, 13, None, STA, tx=None),
  ])
  df.loc[2, "tx"] = None
  out = ana.assign_channel(df)
  assert out.loc[2, "ch_match"] == "same"
