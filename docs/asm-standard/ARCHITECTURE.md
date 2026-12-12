---
title: asm-standard — asm family architecture standard
last_updated: 2026-12-12
tags:
  - asm-standard
  - architecture
  - kaizen
  - lean4
  - kraken
---

# asm-standard — asm family architecture standard

この文書は NyxFoundation asm family（`codec-asm` / `crypto-asm` / `quic-asm` / `p2p-asm`）が
参照する単一の構成標準である。各 family リポジトリの README は本書の特定コミット
（`NyxFoundation/verity@<sha>/docs/asm-standard/ARCHITECTURE.md`）をコミットでピンし、
標準変更は verity 側の PR で行い、各リポジトリはピンを更新して追随する。

## 1. 目的と適用範囲

- 対象: Kraken 駆動の検証済みアセンブリ一族（x86-64 先行、rv64 は LeanAsm 凍結資産）。
- 家族マップと依存方向は不変: `p2p-asm → quic-asm → {crypto-asm, codec-asm} → {LeanAsm, Kraken}`、
  `crypto-asm → codec-asm`。一方向・循環禁止。
- 本書は構成・契約・運用の正本であり、リポ固有の設計詳細は各リポ `docs/` に置く。

## 2. ABI

- 呼出規約: System V AMD64（x86-64）。Kraken の `SysV` / `Win64` / `AAPCS64` 記述と対応させ、
  検証対象の呼出国と一致させる。
- エントリ: 一POINTER C ABI。caller-owned data/workspace/stack バッファ、callee-owned 破壊
  レジスタは routine 契約に明記する（p2p-asm docs/design.md §5.3 の契約を集約）。

## 3. registers 配列入口

- 32-word レジスタコンテキスト（`x[32]`、System V マップ）を入口とし、 routine 引数は
  呼出規約のレジスタ割付に従う。
- 戻り値は `rax`（返却 0=拒否 / 1=受理 等、routine ごとの契約に記載）。
- 入口検査: 揃え・範囲・書込可否は descriptor 契約（§5）が先に検査する。

## 4. メモリ契約

- 領域: base/capacity/flags(writable) の descriptor と、slot/generation/offset/length の
  reference（8 バイト境界、LE64 フィールド）。
- 長さ検査に成功してから `capacity - length` を計算し、underflow を起こさない。
- 空領域・one-past-end の表現可能性、64 ビットアドレス空間からの非はみ出し、
  書込領域同士とコード領域の非重なりは descriptor 生成側の前提。
- 所有権: 受信は step 中の読み取り専用貸与、返却後は核所有の有界領域へコピー。
  送信バッファは結果通知まで不変。解放と世代更新を対応させ、失効ハンドルと二重解放を拒否。

## 5. Limits

- `Limits` を全上限の唯一の設定元とし、listen/receive 前に整合性を検査する。
- 数値はローカル方針であり RFC 上限と混同しない。有限の既定値を必須とし、
  無限許容・未設定を認めない。
- 受信レート、パケット、ストリーム、入出力キュー、外部要求、量子あたり命令数の
  各上限群は design.md §5.4 の表を正本として集約する。

## 6. ISA 対応範囲

| トラック | 対応 |
| --- | --- |
| rv64（LeanAsm 凍結） | `CodecAsm.Rv64` が再輸出する 33 命令 profile（整数算術・分岐・jump・LBU/LD/SB/SD・MUL/MULHU/DIVU/REMU）。opcode 追加は明示的な proof 変更 |
| x86-64（Kraken 第一適用先） | Kraken `X64` user-mode 64-bit 意味論（flags・部分レジスタ・ADX/BMI/BMI2 系、SDE fuzzing および Intel 機械可読意味論との照合済み） |
| 将来 | Kraken risc-v 対応着陸時に full 移行を再評価 |

- Kraken 意味論自体は信頼境界（goldilocks-asm と同一立場）。エンコードではなく
  アセンブリレベルで検証し、`PrintATT` 経由で `.s` を出力する。

## 7. 検証の単位

- leaf 契約: ASM routine ごとに `ProcSpec`（Kraken）または Spec↔ASM 対応（LeanAsm 側）を
  一単位とし、全入力対応・命令数上限・所有範囲を明記する。
- 差分: 独立モデル、独立 oracle（RFC/Go/Python）、GNU byte 等価、QEMU/SDE 実行の
  4 点照合を基本形とする。
- 公理監査: 各リポジトリの `Tests.Axioms`（または同等監査モジュール）が theorem 集合の
  公理依存を `propext` / `Classical.choice` / `Quot.sound` に閉じていることをビルド時に強制する。
- proof test は各 family リポジトリの `lean/<Ns>/Tests/**` に置き、Python/QEMU 差分 harness は
  `tests/` に置く。`.build` 生成物は追跡しない。

## 8. 標準変更の手順

1. verity 側で `docs/asm-standard/ARCHITECTURE.md` を PR 修正する。
2. マージ後に新 SHA を確定し、family 4 リポジトリの README ピンをそれぞれ PR で更新する。
3. ピン更新PRでは `lake build` + 各自の proof test 群が緑であることを根拠に添える。

## 9. 家族規約（抽出時確定）

- リポ名は kebab-case（`codec-asm` / `crypto-asm` / `quic-asm`）、package namespace は
  `CodecAsm` / `CryptoAsm` / `QuicAsm`（p2p-asm は互換のため `Libp2pAsm` を維持）。
- 新規に書くコードは Kraken ベース（`.S` + Kraken 検証）を第一候補とし、凍結資産に
  Kraken を混入させない。二本立て（rv64 凍結パスとの併存）を維持する。
- 新規リポジトリの lean ライブラリは `autoImplicit = false` / `relaxedAutoImplicit = false`
  を lakefile `leanOptions` に課す（goldilocks-asm 型）。
- 初回 push は master 直、以降は branch + PR。primary branch は master（家族統一）。
- 抽出単位の受け入れ条件: `lake build` 緑 + proof test 群緑 + 公理監査緑。
