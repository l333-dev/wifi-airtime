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

| ファイル | 内容 |
|---|---|
| `1_total_occupancy.csv` | 全送信元の合計の占有率（条件×チャネル×日）。`<日>` は airtime_ampdu、`<日>_raw` は airtime（A-MPDU 補正前）から |
| `2_own_breakdown.csv` | ch1 の自分の機器だけの占有率（宛先の種類、AP の Beacon、再送、外部）。再送は `retry`（Retry ビットだけ）と `retry_or_retx`（Retry ビットか ana.py の `retx`）。AP は Retry ビットを立てずに再送するので、再送の量は `retry_or_retx` で見る |
| `3_group_after_beacon.csv` | AP のグループ宛てデータが Beacon の何ミリ秒後に出たか（省電力・DTIM の確認） |
| `4_own_frame_kinds.csv` | ch1 の自分の機器のフレームを、種類×宛先×プロトコルで数えたもの |
| `5_power_save.csv` | 自分の機器ごとの Null Data と PM=1 の件数 |
| `6_ap_beacon_capture.csv` | AP の Beacon 取得率 |
| `7_response_est_upper.csv` | 補足。ch1 の記録されていない応答フレーム（Block Ack、ACK）の推定エアタイム（ana.py の `airtime_resp_est`）。上限値（応答が必ず返ったと仮定）。表1〜6 の占有率には足していない |

## エアタイムの列

表はすべて、A-MPDU をまとまり単位で計算した `airtime_ampdu` 列（ana.py）を使う。1行ずつ計算した `airtime` 列は A-MPDU のプリアンブルを重ねて数えるため、大きめになる。比較のため、表1にだけ `airtime` の値（`_raw`）を並べる。

## 自分の機器の数え方

- 自分の機器 = `device` が `external`、`no_src`、`unknown` 以外（`report.py` の `NOT_OWN`）
- `device` は ana.py の `tx`（ACK/CTS は推定した送信元）から引く。自分の機器が返した ACK/CTS は、その機器の分として表2・表4・表5に入る
  - ACK の宛先（addr1）はユニキャストなので、表2では `unicast` に入る。ブロードキャストには ACK が無いので、これでユニキャストの ACK のコストも含めて比べられる
  - `no_src` は「送信元を推定できなかった ACK」。自分の機器の分から外れるので、その分だけ自分の機器の占有率は小さめ（下限）になる
- 以前（`device` を `src` から引いていた版）の結果と比べる時は、ACK/CTS の分だけ自分の機器の値が増えていることに注意する
