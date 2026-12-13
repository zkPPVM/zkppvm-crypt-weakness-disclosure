# 密码学弱点的零知识披露

我们提出 **零知识私有程序虚拟机（zkPPVM，zero-knowledge Private Program Virtual Machine）**，用于在**不泄露攻击方法**的前提下，披露密码学弱点。

[English](README.md) | **中文**

## 动机

<p align="center">
  <img src="docs/images/motivation.png" alt="安全披露的两难" width="900">
</p>

漫画有三格。每一格给出一种不可行的做法。

1. **只有声明。** 没有证据，没有人会信。
2. **权威背书。** 不存在真正意义上的权威。人们会因利益冲突而说谎，因此“权威”背书不会让人相信。
3. **直接公开攻击代码。** 方法会扩散，破坏不可逆。

## 问题陈述

核心问题是下面这一点。

> 如何在不泄露攻击方法，也不依赖权威机构背书的前提下，向所有人证明某个密码学困难问题已经不再困难？

协议必须满足五条要求。

1. 证明存在一种能攻破密码学困难问题的有效攻击方法。
2. 消除串通作弊的可能性。
3. 不泄露攻击方法。
4. 证明过程不对真实系统产生破坏。
5. 不依赖权威机构背书。

## 威胁模型

威胁模型包含两个角色。

- **证明者（Prover）。** 证明者可能真的掌握攻击方法，但出于保护社会的目的不公开。证明者也可能只是制造假新闻。恶意证明者会试图在没有有效攻击的情况下声称攻击成功。
- **验证者（Verifier）。** 验证者不信任权威机构，并拥有公开随机信标（public randomness beacon）。一个例子是预先约定高度的比特币最新区块头哈希。恶意验证者可能试图提取攻击方法，或利用证明过程破坏真实系统。

任意一方都可能被攻击者控制。

## 从 zkVM 到 zkPPVM

具备零知识性的零知识虚拟机（zkVM，zero-knowledge virtual machine）证明的是下面这种关系。[^zkvm]

```text
y_pub = P(x_pub, x_priv)
```

- 公开值是程序 `P`，公开输出 `y_pub` 和公开输入 `x_pub`。
- 隐私值是隐私输入 `x_priv` 和所有中间计算结果。

zkVM 不隐藏程序。验证者知道 `P`。

我们提出 **零知识私有程序虚拟机（zkPPVM，zero-knowledge Private Program Virtual Machine）**。它采用不同的命题。

```text
我拥有 P，使得：
    y_pub = P(x_pub)
且  H(P) = P_digest
```

- 公开值是 `P_digest`，`y_pub` 和 `x_pub`。
- 隐私值是程序 `P` 和所有中间计算结果。

## 协议

协议包含五步。

1. **证明者承诺。** 证明者计算 `P_digest = H(P)`，公开 `P_digest`。
2. **验证者生成挑战。** 验证者从公开随机信标生成 `x_pub` 和公开谓词 `φ(x_pub, y_pub)`。
3. **证明者生成证明。** 证明者为下面的命题生成证明 `π`，并公开 `π`。
   ```text
   y_pub = P(x_pub)  且  H(P) = P_digest
   ```
4. **验证者验证。** 验证者用 `P_digest`，`x_pub` 和 `y_pub` 验证 `π`，并验证 `φ(x_pub, y_pub)`。
5. **重复。** 可以用新的随机数重复步骤 2 到 4。

一个例子是整数分解。

- `P` 是整数分解程序。
- `x_pub = N`，满足 `N = p · q`。
- `y_pub = (p, q)`。

协议从以下几个方面满足这五条要求。

1. **攻击确实有效。** zkVM 具有完备性（completeness）和可靠性（soundness）。有效 `π` 意味着程序与输出的关系确实成立。
2. **无法串通。** 证明者在挑战 seed 产生之前承诺 `P`。zkPPVM 没有 `x_priv`，因此即使证明者看到正确答案，也无法改变 `P` 的输出。[^collusion]
3. **攻击方法保持私有。** `P` 和中间状态保持私有，因为该证明具有零知识性（zero-knowledge）。
4. **验证者不能借证明过程让证明者攻击真实系统。** 验证者使用公开随机信标和公开谓词，无法操纵挑战让证明过程攻击生产系统。
5. **协议不依赖权威机构。** 完备性（completeness）和可靠性（soundness）取代机构背书。

## 实现

最快的 demo 路径如下。

- 复用现有的 zkVM。
- 为私有攻击程序写一个**公开解释器** `P`。
- 证明这个解释器正确执行了私有程序。

本仓库里，这个解释器就是公开的 RV32IM 解释器。私有程序是由它执行的扁平内存镜像。

- `P_digest` 是扁平 RV32IM 程序镜像的 SHA-256。
- 公开解释器是 `images/interp.elf`，ImageID 为 `I_root`。
- 证明者的私有程序 `P` 就是程序镜像。
- `x` 是完整的公开输入。
- `y` 是公开输出。
- 公开数据只包含 `P_digest`，`x` 和 `y`。

本仓库中的攻击程序是公开示例。任何人都可以把它们当作证明者运行。隐私性质针对真实证明者的 `P`，不针对这些示例。

我们使用 RISC Zero 作为底层 zkVM，实现基于解释器的 zkPPVM 版本。RISC Zero 是一个通用 zkVM，执行 RISC-V 程序，并生成验证者可以检查的 receipt。我们选择 RISC Zero，是因为以下性质。

- **零知识性。** RISC Zero 是相对少数具备零知识性的 zkVM 之一。它把 rv32im 执行轨迹隐藏在递归 witness 中，因此证明保持零知识性。
- **抗量子友好的证明系统。** RISC Zero 默认的 succinct receipt 使用 zk-STARK。它们透明，基于哈希，不需要可信设置，也不依赖椭圆曲线和配对假设。Groth16 receipt 存在，但不是抗量子的，本仓库的验证者会拒绝它。
- **实用的 RISC-V 和 Rust 工具链。** guest 是普通的 Rust `no_std` 程序，用 `risc0-build` 构建。host 证明者是 Rust crate。这让公开解释器和本地 CPU 证明者对可复现 demo 来说足够实用。

本仓库固定 `risc0-zkvm` 3.1.0，并默认使用 succinct receipt。

## Demo 软硬件要求

### 硬件

- 64-bit Linux 或 macOS 机器。我们在 Apple M6，12 核，16 GB RAM，macOS arm64 上测得下面的数据。
- **16 GB RAM** 足够跑完 9 个 succinct demo。61-bit DSA 的峰值约 **10.0 GiB**，其余 demo 更小。
- demo 不需要 GPU，并使用**本地 CPU 证明者**。
- 预留数 GB 磁盘，用于 Rust 构建产物，proof 产物和 target 目录。
- 测试机上每个 succinct demo 的证明时间约为 **10 秒到 185 秒**，取决于 demo。

### 软件

- Rust 和 Cargo，stable toolchain。当前版本是 **1.100.1**。
- `git`，需要拉取 submodule。
- 辅助脚本使用 Python 3。
- 原生依赖需要 C 工具链。macOS 的 Xcode CommandLineTools 提供 clang，Linux 使用 gcc 或 clang。
- 只跑 demo 时，不需要 RISC Zero toolchain，也不需要 RISC-V 交叉工具链。仓库已包含 `images/interp.elf`，`images/interp.id` 和 `prover/images/*.bin`。
- 重建解释器时，先用 `./scripts/fetch_risc0.sh` 安装 RISC Zero toolchain，再运行 `./scripts/build_interp.sh`。
- 重建攻击程序时，先运行 `rustup target add riscv32im-unknown-none-elf`，用 `./scripts/fetch_toolchain.sh` 安装 RISC-V GCC 和 objcopy，再运行 `./scripts/build_programs.sh`。
- 跑差分测试时，用 `./scripts/build_oracle.sh` 构建 rv32emu oracle。

macOS 如果只有 CommandLineTools，没有完整 Xcode，`risc0-sys` 的 Metal kernel 构建可能失败。运行下面的命令。

```bash
./scripts/macos_metal_stub.sh
export PATH="$PWD/.risc0-tools:$PATH"
```

`scripts/demo.sh` 和 `scripts/test.sh` 会自动处理。CPU 证明者不需要 Metal kernel。

## 快速开始

```bash
git clone --recursive <repo-url>
cd zkvm-based-crypto-attack-disclosure
cargo build --release

# 跑全部 demo
./scripts/demo.sh

# 跑单个 demo
./scripts/demo.sh md5-lengthext 0x1
```

本仓库提供以下 demo。

`chacha20-nonce-reuse`，`dsa-nonce-reuse-30bit`，`dsa-nonce-reuse-61bit`，
`md5-lengthext`，`otp-reuse`，`rsa-commonmod`，`rsa-fermat-factor`，
`rsa-hastad-broadcast`，`rsa-trial-division`

`demo.sh` 按顺序执行四步协议。

```text
commit → derive → prove → verify
```

示例中的 `0x1` 是验证者的演示 seed。seed 是 `derive` 用来生成 `x` 和 checker 的随机挑战输入。生产环境必须由验证者在 `P_digest` 公布之后，从公开随机信标重新采样 seed。

## 手动步骤

下面的命令使用 `cargo build --release` 生成的二进制。

```bash
# 1. 证明者公布 P_digest
./target/release/prover commit --demo md5-lengthext

# 2. 验证者从可信 seed 派生 x 和 checker
./target/release/verifier derive --demo md5-lengthext \
    --seed 0x1 --digest <P_digest> \
    --out artifacts/md5-lengthext.challenge.json

# 3. 证明者在 challenge 的 x 上生成证明
./target/release/prover prove --demo md5-lengthext \
    --digest <P_digest> \
    --challenge artifacts/md5-lengthext.challenge.json \
    --out artifacts/md5-lengthext

# 4. 验证者重新派生 x 和 checker，然后验证
./target/release/verifier verify --demo md5-lengthext \
    --seed 0x1 --digest <P_digest> \
    --proof artifacts/md5-lengthext.proof
```

## 未来工作

- **效率与规模。** 目前只支持玩具级的攻击代码。基于解释器的证明成本，远不足以参与当前关于密码学困难问题的广泛争论。更好的做法是实现**原生 zkPPVM**，而不是本 demo 使用的基于解释器的架构。
- **Seed 来源。** 当前 demo 把 seed 作为命令行参数，不检查来源。证明者和每一个验证者都必须验证公开随机信标的输出。证明者验证是为了防止恶意验证者选择 seed，把证明过程变成对真实系统的攻击。验证者验证是为了防止证明者与验证者串通，挑选有利的 seed。

## 许可证

本项目采用 GNU General Public License v3.0 许可证。见 [LICENSE](LICENSE)。

[^zkvm]: 相当多的 zkVM 并不具备零知识性，尽管它们被称为*零知识证明*虚拟机。

[^collusion]: 以大数分解为例。验证者公开选择素数 `p`、`q`，公开 `x_pub = N = p q` 和 `y_pub = (p, q)`。如果 zkPPVM 提供 `x_priv`，证明者就可以在看到它们之后设 `x_priv = y_pub`，而 `P` 可以*事先*被编程为输出 `x_priv`。这样的证明不能说明证明者有分解能力。没有 `x_priv` 时，`y_pub` 由 `P` 和 `x_pub` 固定，因此证明者无法在不被发现的情况下操纵输出。
