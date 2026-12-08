# 2026年11月のブロードキャスト実験

- キャプチャ：`captures/`（コミットしない）。ファイル名は `条件_チャネル_日_月_年.pcapng`
  - 条件：file（ファイル転送）、idle（通信なし）、loop（Pi1 の再接続ループ）
  - チャネル：モニターの受信チャネル ch1〜ch4。実験機器は ch1
  - 日：2026-11-25、2026-11-26。各ファイル約300秒
- 機器：AP_Pi3（AP）、Pi1（STA）、Pi2（STA）。MAC は `devices.csv`（コミットしない）

## 手順

```bash
python ana.py captures -o out --devices devices.csv
python experiments/2026-11_bcast/report.py out
```

`out/report/` に次の表ができる。

## 解析の方針

- **自分の機器に絞る。** 外部の機器の通信は、モニターが拾えない分（RTS だけ記録されてデータが無いなど）が多く、量を正しく測れないため。外部の値は「参考」の列（表2の `external_ref`、表7の `external_upper`）にだけ出す
- **取りこぼしを補正する。** ana.py の `airtime_corr` 列（シーケンス番号と Beacon の取得率から割り戻した値。小さめ）と `airtime_corr_tx` 列（送信回数で見た取得率から割り戻した値。大きめ）の幅で示し、補正前の `airtime_ampdu`（記録されたフレームだけの値）も並べる
- **別チャネルの混入は分けて記録する。** 占有率には ana.py の `ch_match` が `same`（フレームの BSS のチャネル = モニターのチャネル）の行だけを入れる。`other`（隣のチャネルから混ざった）と `unknown` は、表1の `own_other_ch`・`own_unknown_ch` と表9に別に出す
- **フレーム交換ごとのエアタイムを出す。** RTS/CTS/データ/ACK などの1組を1回として、SIFS と記録されていない応答の推定を含めたエアタイムを表8に出す（ana.py の `exchanges.csv`）

| ファイル | 内容 |
|---|---|
| `1_own_occupancy.csv` | 自分の機器の占有率（条件×チャネル×日）。`own_captured`（同じチャネル、補正前）、`own_corrected`〜`own_corrected_tx`（同じチャネル、取りこぼしを補正。小さめ〜大きめ）、`own_other_ch`（別チャネルから混ざった分）、`own_unknown_ch`（チャネル不明） |
| `2_own_breakdown.csv` | ch1 の自分の機器だけの占有率（宛先の種類、AP の Beacon、再送）。各列に補正前と補正後（`_corr`、`_corr_tx`）。再送は `retry`（Retry ビットだけ）と `retry_or_retx`（Retry ビットか ana.py の `retx`）。AP は Retry ビットを立てずに再送するので、再送の量は `retry_or_retx` で見る。`external_ref` は外部の参考値（下限） |
| `3_group_after_beacon.csv` | AP のグループ宛てデータが Beacon の何ミリ秒後に出たか（省電力・DTIM の確認） |
| `4_own_frame_kinds.csv` | ch1 の自分の機器のフレームを、種類×宛先×プロトコルで数えたもの（同じチャネルだけ。補正前と補正後） |
| `5_power_save.csv` | 自分の機器ごとの Null Data と PM=1 の件数 |
| `6_ap_beacon_capture.csv` | AP の Beacon 取得率 |
| `7_response_est_upper.csv` | 補足。ch1 の記録されていない応答フレーム（Block Ack、ACK）の推定エアタイム（ana.py の `airtime_resp_est`）。上限値（応答が必ず返ったと仮定）。表1〜6 の占有率には足していない |
| `8_own_exchanges.csv` | ch1 の自分の機器が始めたフレーム交換を、機器×宛先の種類×フレームの並びでまとめたもの。回数（補正前・補正後）、1回あたりのエアタイム（µs。記録されたフレーム＋応答の推定＋SIFS）とその内訳、再送を含む割合、占有率（補正後。`occupancy_corr_pct`〜`occupancy_corr_tx_pct`） |
| `9_other_channel.csv` | 別チャネルの混入の記録。全ファイルについて、送信元（own / external / no_src）×`ch_match`×BSS のチャネルごとの件数と占有率（補正前） |

## エアタイムの列

表は、取りこぼしを補正した `airtime_corr`・`airtime_corr_tx` 列と、補正前の `airtime_ampdu` 列（ana.py）を使う。どちらも A-MPDU をまとまり単位で計算した値。表8（フレーム交換）だけは、SIFS と記録されていない応答の推定（上限値）も含む。以前の表1（全送信元の合計）は、外部の機器を正しく測れないため外した。

## 自分の機器の数え方

- 自分の機器 = `device` が `external`、`no_src`、`unknown` 以外（`report.py` の `NOT_OWN`）
- `device` は ana.py の `tx`（ACK/CTS は推定した送信元）から引く。自分の機器が返した ACK/CTS は、その機器の分として表2・表4・表5に入る
  - ACK の宛先（addr1）はユニキャストなので、表2では `unicast` に入る。ブロードキャストには ACK が無いので、これでユニキャストの ACK のコストも含めて比べられる
  - `no_src` は「送信元を推定できなかった ACK/CTS」。自分の機器の分から外れるので、その分だけ自分の機器の占有率は小さめ（下限）になる
- 以前（`device` を `src` から引いていた版）の結果と比べる時は、ACK/CTS の分だけ自分の機器の値が増えていることに注意する
