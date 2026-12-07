"""テスト共通の設定

リポジトリの一番上のフォルダを import の検索先に入れ、テストから ana.py を読めるようにする。
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
