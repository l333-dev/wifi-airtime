"""ana.py のテスト。エアタイムの計算式と、分類・集計の決まりが正しいかを確かめる

実行方法（リポジトリの一番上のフォルダで）:
  python -m unittest discover tests

期待値は、IEEE 802.11-2020 の送信時間の式から手で計算した値。
各テストのコメントに計算の内訳を書いてある（論文で計算の妥当性を説明する時の根拠にもなる）。
"""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

import pandas as pd

# tests/ の1つ上（リポジトリの一番上）にある ana.py を読めるようにする
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ana  # noqa: E402

F24 = 2412  # 2.4GHz帯（チャネル1）。OFDM系には信号拡張6マイクロ秒が付く
F5 = 5180   # 5GHz帯（チャネル36）。信号拡張は付かない


class TestCck(unittest.TestCase):
  def test_ack_1mbps(self):
    # ACK（14バイト）を1Mbps・ロングプリアンブルで: 192 + 14×8÷1 = 192 + 112 = 304
    self.assertEqual(ana.airtime_cck(14, 1.0, False), 304)

  def test_1mbps_ignores_short_preamble(self):
    # 1Mbpsではショートプリアンブルを使えないので、フラグが立っていてもロング（192）
    self.assertEqual(ana.airtime_cck(14, 1.0, True), 304)

  def test_11mbps_short(self):
    # 11Mbps・ショート: 96 + ceil(112÷11 = 10.18) = 96 + 11 = 107
    self.assertEqual(ana.airtime_cck(14, 11.0, True), 107)


class TestOfdm(unittest.TestCase):
  def test_ack_6mbps_5ghz(self):
    # 6Mbps（1シンボル24ビット）: ceil((16 + 112 + 6) ÷ 24 = 5.58) = 6シンボル → 20 + 6×4 = 44
    self.assertEqual(ana.airtime_ofdm(14, 6.0, F5), 44)

  def test_ack_6mbps_24ghz(self):
    # 2.4GHz帯では信号拡張6を足す: 44 + 6 = 50
    self.assertEqual(ana.airtime_ofdm(14, 6.0, F24), 50)

  def test_1500_54mbps_5ghz(self):
    # 54Mbps（216ビット）: ceil((16 + 12000 + 6) ÷ 216 = 55.66) = 56シンボル → 20 + 224 = 244
    self.assertEqual(ana.airtime_ofdm(1500, 54.0, F5), 244)

  def test_unknown_freq_is_24ghz(self):
    # 周波数が分からない時は2.4GHz帯とみなす（信号拡張を足す）
    self.assertEqual(ana.airtime_ofdm(14, 6.0, None), 50)


class TestHt(unittest.TestCase):
  def test_mcs7_long_gi(self):
    # MCS7・20MHz（260ビット）、1ストリーム: プリアンブル 32 + 4×1 = 36
    # シンボル数 ceil((16 + 12000 + 6) ÷ 260 = 46.2) = 47 → 188。2.4GHzで +6 → 36 + 188 + 6 = 230
    self.assertEqual(ana.airtime_ht(1500, 7, False, False, F24), 230)

  def test_mcs7_short_gi(self):
    # ショートGI: 47シンボル × 3.6 = 169.2 → 4の倍数に切り上げて 172 → 36 + 172 + 6 = 214
    self.assertEqual(ana.airtime_ht(1500, 7, False, True, F24), 214)

  def test_mcs15_two_streams(self):
    # MCS15: 2ストリーム（260×2 = 520ビット）、HT-LTF 2個 → プリアンブル 32 + 8 = 40
    # ceil(12022 ÷ 520 = 23.1) = 24シンボル → 96。40 + 96 + 6 = 142
    self.assertEqual(ana.airtime_ht(1500, 15, False, False, F24), 142)

  def test_stbc(self):
    # MCS0（26ビット）、90バイト、5GHz。送るビット数 16 + 720 + 6 = 742
    # STBCなし: ceil(742 ÷ 26 = 28.5) = 29シンボル、プリアンブル 36 → 36 + 116 = 152
    self.assertEqual(ana.airtime_ht(90, 0, False, False, F5, stbc=0), 152)
    # STBCあり: 2 × ceil(742 ÷ 52 = 14.3) = 30シンボル（偶数）、時空間ストリーム2 → HT-LTF 2個でプリアンブル 40
    # → 40 + 120 = 160
    self.assertEqual(ana.airtime_ht(90, 0, False, False, F5, stbc=1), 160)

  def test_two_encoders(self):
    # MCS31・40MHz（540×4 = 2160ビット、300Mbps超）は BCC符号器が2個 → TAILは 6×2 = 12ビット
    # 1617バイト: 16 + 12936 + 12 = 12964 → ceil(12964 ÷ 2160 = 6.0019) = 7シンボル
    # （TAILが6ビットなら 12958 ÷ 2160 = 5.999 で6シンボルになる。ここで差が出る）
    # プリアンブル 32 + 4×4 = 48。5GHz → 48 + 28 = 76
    self.assertEqual(ana.airtime_ht(1617, 31, True, False, F5), 76)

  def test_out_of_range(self):
    self.assertIsNone(ana.airtime_ht(100, 32, False, False, F24))  # MCS 32 以上は未対応
    # MCS31（4ストリーム）にSTBCを足すと時空間ストリームが5になり、規格に無い
    self.assertIsNone(ana.airtime_ht(100, 31, False, False, F24, stbc=1))


class TestPhy(unittest.TestCase):
  def test_types(self):
    self.assertEqual(ana.phy_type(1.0, None, False, False, False), "CCK")
    self.assertEqual(ana.phy_type(24.0, None, False, False, False), "OFDM")
    self.assertEqual(ana.phy_type(None, 7, False, False, False), "HT")
    self.assertEqual(ana.phy_type(None, 7, True, False, False), "HT-GF")
    self.assertEqual(ana.phy_type(None, None, False, True, False), "VHT")
    self.assertEqual(ana.phy_type(None, None, False, False, True), "HE")

  def test_unknown_rate(self):
    # 規格に無い速度（HTの65Mbpsなど）、0、無し は計算しない（間違った式を使わない）
    for rate in (65.0, 0.0, None):
      self.assertEqual(ana.phy_type(rate, None, False, False, False), "unknown")
      self.assertIsNone(ana.calc_airtime("unknown", 100, rate, False, None, False, False, 0, F24))

  def test_calc_dispatch(self):
    self.assertEqual(ana.calc_airtime("CCK", 14, 1.0, False, None, False, False, 0, F24), 304)
    self.assertEqual(ana.calc_airtime("OFDM", 14, 6.0, False, None, False, False, 0, F24), 50)
    self.assertEqual(ana.calc_airtime("HT", 1500, None, False, 7, False, False, 0, F24), 230)


def data_frame(to_ds, from_ds, addr1, addr3):
  """destination_address() に渡す、データフレームの代わり（必要な属性だけ持つ）"""
  return SimpleNamespace(type=2, addr1=addr1, addr3=addr3,
                         FCfield=SimpleNamespace(to_DS=to_ds, from_DS=from_ds))


class TestAddress(unittest.TestCase):
  def test_cast(self):
    self.assertEqual(ana.classify_cast("FF:FF:FF:FF:FF:FF"), "broadcast")
    self.assertEqual(ana.classify_cast("01:00:5e:00:00:fb"), "multicast")  # IPv4マルチキャスト
    self.assertEqual(ana.classify_cast("33:33:00:00:00:fb"), "multicast")  # IPv6マルチキャスト
    self.assertEqual(ana.classify_cast("b8:27:eb:1d:39:3f"), "unicast")
    self.assertEqual(ana.classify_cast(None), "unknown")

  def test_sta_to_ap_broadcast(self):
    # STA→APのブロードキャスト（ToDS=1）: addr1 はAP（ユニキャスト）、本当の宛先は addr3
    d = data_frame(True, False, "cc:e1:d5:1a:8d:33", "ff:ff:ff:ff:ff:ff")
    self.assertEqual(ana.destination_address(d), "ff:ff:ff:ff:ff:ff")

  def test_ap_to_sta(self):
    # AP→STA（FromDS=1）: 本当の宛先は addr1
    d = data_frame(False, True, "ff:ff:ff:ff:ff:ff", "b8:27:eb:1d:39:3f")
    self.assertEqual(ana.destination_address(d), "ff:ff:ff:ff:ff:ff")


def ht_row(time, frame_len, ref):
  """apply_ampdu() のテスト用に、HTフレーム1行分の辞書を作る（MCS7・20MHz・ロングGI・2.4GHz）"""
  return {"time": time, "frame_len": frame_len, "phy": "HT", "mcs": 7, "bw40": False,
          "short_gi": False, "stbc": 0, "freq": F24, "ampdu_ref": ref,
          "airtime": ana.airtime_ht(frame_len, 7, False, False, F24)}


class TestAmpdu(unittest.TestCase):
  def test_merge(self):
    df = pd.DataFrame([ht_row(1.0, 101, 5), ht_row(1.0001, 202, 5), ht_row(1.0002, 1500, 5),
                       ht_row(2.0, 1500, None)])  # 最後の1行はA-MPDUではない
    df = ana.apply_ampdu(df)
    # 全体の長さ: (4+101=105 → 詰め物で108) + (4+202=206 → 208) + (4+1500=1504、最後なので詰め物なし) = 1820
    whole = ana.airtime_ht(1820, 7, False, False, F24)
    self.assertAlmostEqual(df["airtime"].iloc[:3].sum(), whole)
    # 各フレームへの割り当ては長さの割合（108 : 208 : 1504）
    self.assertAlmostEqual(df["airtime"].iloc[0], whole * 108 / 1820)
    self.assertEqual(list(df["ampdu_n"].iloc[:3]), [3, 3, 3])
    # A-MPDUでない行は、1フレームずつの計算のまま
    self.assertEqual(df["airtime"].iloc[3], ana.airtime_ht(1500, 7, False, False, F24))
    self.assertTrue(pd.isna(df["ampdu_n"].iloc[3]))

  def test_merge_is_shorter(self):
    # まとめた方が、プリアンブルを1回しか数えないので短くなる
    rows = [ht_row(1.0 + i * 1e-4, 1500, 9) for i in range(4)]
    separate = sum(r["airtime"] for r in rows)
    merged = ana.apply_ampdu(pd.DataFrame(rows))["airtime"].sum()
    self.assertLess(merged, separate)


class TestSummarize(unittest.TestCase):
  def test_keeps_empty_values(self):
    # mcs が空欄（HTでないフレーム）の行も、集計から消えないこと
    df = pd.DataFrame({"file": "a.pcapng", "time": [0.0, 1.0, 2.0],
                       "mcs": [7, None, None], "airtime": [100.0, 50.0, 50.0]})
    table = ana.summarize(df, "mcs")
    self.assertEqual(table["airtime_us"].sum(), 200.0)
    self.assertEqual(table["frames"].sum(), 3)


def beacons(seqs):
  """beacon_capture() のテスト用に、102.4ミリ秒ごとのBeaconの表を作る"""
  return pd.DataFrame({"file": "a.pcapng", "time": [i * 0.1024 for i in range(len(seqs))],
                       "type": 0, "subtype": 8, "seq": seqs, "src": "aa:aa:aa:aa:aa:aa",
                       "device": "AP", "beacon_int_tu": 100})


class TestBeaconCapture(unittest.TestCase):
  def test_one_lost(self):
    # 0〜9 のうち 5 だけ取りこぼした → 受信9件、取りこぼし1件、取得率 0.9
    row = ana.beacon_capture(beacons([0, 1, 2, 3, 4, 6, 7, 8, 9])).iloc[0]
    self.assertEqual(row["lost_by_seq"], 1)
    self.assertAlmostEqual(row["rate_by_seq"], 0.9)

  def test_wraparound(self):
    # 4095 の次は 0。一周をまたいでも取りこぼしにならない
    row = ana.beacon_capture(beacons([4094, 4095, 0, 1])).iloc[0]
    self.assertEqual(row["lost_by_seq"], 0)

  def test_counter_reset(self):
    # 番号が 102 → 5 に戻った（APの再起動など）。取りこぼし数千件と数えない
    row = ana.beacon_capture(beacons([100, 101, 102, 5, 6])).iloc[0]
    self.assertEqual(row["lost_by_seq"], 0)
    self.assertEqual(row["seq_jumps"], 1)


if __name__ == "__main__":
  unittest.main()
