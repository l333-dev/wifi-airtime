"""airtime_ht（HT の送信時間計算、特に Short GI の丸め）のテスト"""

import ana


def test_ht_short_gi_exact_multiples():
  # MCS 0（20MHz、1ストリーム）: 1シンボル 26 ビット、プリアンブル 36µs、2.4GHz 信号拡張 6µs
  # n_sym = 30 のフレーム長: (16 + 8*L + 6) = 30 * 26 = 780 → 8*L = 758 → L = 94 (774ビット → 30シンボル)
  # Short GI: 30 * 3.6 = 108.0µs（厳密に 4µs の倍数 = 27 * 4）。浮動小数点だと 112µs に化けやすい
  assert ana.airtime_ht(94, mcs=0, bw40=False, short_gi=True, freq=2412) == 36 + 108 + 6

  # n_sym = 60: 60 * 26 = 1560 → 8*L = 1538 → L = 192 (1558ビット → 60シンボル)
  # 60 * 3.6 = 216.0µs（厳密に 54 * 4）
  assert ana.airtime_ht(192, mcs=0, bw40=False, short_gi=True, freq=2412) == 36 + 216 + 6

  # n_sym = 70: 70 * 26 = 1820 → 8*L = 1798 → L = 224 (1814ビット → 70シンボル)
  # 70 * 3.6 = 252.0µs（厳密に 63 * 4）
  assert ana.airtime_ht(224, mcs=0, bw40=False, short_gi=True, freq=2412) == 36 + 252 + 6


def test_ht_short_gi_non_multiples():
  # n_sym = 1: L = 1 → (16 + 8 + 6)/26 = 30/26 → 2シンボル → 2 * 3.6 = 7.2 → 8µs
  assert ana.airtime_ht(1, mcs=0, bw40=False, short_gi=True, freq=5180) == 36 + 8 + 0
  # n_sym = 31: L = 95 → (16 + 760 + 6)/26 = 782/26 = 30.07 → 31シンボル → 31 * 3.6 = 111.6 → 112µs
  assert ana.airtime_ht(95, mcs=0, bw40=False, short_gi=True, freq=2412) == 36 + 112 + 6
