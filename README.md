卒業研究「無線LANにおけるブロードキャストのエアタイム占有問題解決」の解析用プログラム。

## 目的

モニターモードで取得したpcapngファイルから、フレームごとのエアタイムを計算し、分類ごとに占有時間と占有率を集計する。

## 現在できること

- pcapngファイルを読み込み、Wi-Fi(802.11)フレームを1行1フレームの表にする
  - 列: time（受信時刻）、len（長さ）、type、subtype、src、dst
- type（0=管理、1=制御、2=データ）ごとの件数を表示する

## 未実装（予定）

- RadioTapから速度・信号強度などを取り出す
- フレームごとのエアタイムの計算
- 分類ごとの占有時間・占有率の集計
- 結果のCSV保存、グラフ化

## 使用ツール

- python
- scapy
- pandas
- tshark

## 環境構築

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pandas scapy
```

## 使い方

```bash
python ana.py キャプチャファイル.pcapng
```

## 入力の前提

- モニターモードで取得したpcapngファイル（RadioTap付き）
- 取得条件 : 基準チャンネル１、ラズパイ４台

## ファイル構成

- `ana.py`: 解析プログラム
- `README.md`: このファイル
