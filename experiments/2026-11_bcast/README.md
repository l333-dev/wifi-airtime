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
| `1_total_occupancy.csv` | 全送信元の合計の占有率（条件×チャネル×日。同じ条件のファイルが複数あれば平均） |
| `2_own_breakdown.csv` | ch1 の自分の機器だけの占有率（宛先の種類、AP の Beacon、再送、外部） |
| `3_group_after_beacon.csv` | AP のグループ宛てデータが Beacon の何ミリ秒後に出たか（省電力・DTIM の確認） |
| `4_own_frame_kinds.csv` | ch1 の自分の機器のフレームを、種類×宛先×プロトコルで数えたもの |
| `5_power_save.csv` | 自分の機器ごとの Null Data と PM=1 の件数 |
| `6_ap_beacon_capture.csv` | AP の Beacon 取得率（送信間隔からとシーケンス番号からの2通り） |
