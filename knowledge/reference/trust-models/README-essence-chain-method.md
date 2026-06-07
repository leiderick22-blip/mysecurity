# 本质链建模法 (Essence-Chain Modeling)

> 这是本项目用来给每一类安全机制建模的统一方法。认证信任模型(`auth-trust-taxonomy.json`)是第一个用它产出的模型;其他机制(注入防护/隔离/加密/限流/审计/内容过滤等)都按同一配方提炼,后续新识别的机制也照此办理。

## 方法叫什么

不是单一学术名词,是三个方法的组合:

1. **第一性原理 (First Principles)** — 把机制还原到不可再分的本质事实。
2. **不变式抽象 (Invariant Abstraction)** — 找"所有实例里都不变的那个东西",把会变的场景降为实例,把不变的本质升为主干。
3. **生命周期链分解 + 逐环对抗提问 (Lifecycle Decomposition + Per-stage Adversarial Analysis)** — 把本质拆成一条过程链(每环一个阶段),对每环问同一个对抗问题。

项目内工作名:**本质链建模 (Essence-Chain Modeling)**。
思想同源参照:第一性原理 / STRIDE(按威胁维度分解)/ Kill-Chain(按攻击阶段分解)/ 不变式(invariant)。本法按"安全保证的生命周期"分解。

## 为什么这么做(解决什么问题)

传统按"场景/类型"分类(如认证按 U2S/S2S/API)是**表象分类**:
- 场景会无限增殖,永远列不全 → 漏测
- 不同场景的失效模式看似不同,其实共享同一个根因 → 重复劳动 + 看不清本质
- 验证逻辑往往没错,**真正根因在"根选错"或"源头可伪造"**,场景分类看不到这层

本质链建模把"会变的场景"降为"不变本质链的实例",失效高度集中到链的**根**和**源头**两环,审计从"穷举场景"变成"逐环对抗 + 重点盯根"。

## 五步配方 (任何安全机制都套这个)

```
① 找不变量 (Invariant)
   这个机制本质上保证的、唯一不可再分的那一件事是什么?
   例:认证=建立身份信任 / 注入防护=维持数据与代码的边界 /
       隔离=维持边界不被跨越 / 加密=密钥锚定的机密性

② 找过程链 (Lifecycle Chain)
   这个保证是通过哪几个阶段"建立 → 维持 → 验证"的?
   每个阶段是链上一环。环要 MECE(不重不漏)且有先后/依赖关系。

③ 找根 (Root / Anchor)
   整条链最终锚定在哪?哪个根最脆弱?
   铁律:失效高度集中在"根"和"源头(第一环)"。根可伪造则后面全废。

④ 逐环对抗 (Per-stage Adversarial)
   对每一环问同一个问题:
   "这一环能否被攻击者 控制 / 伪造 / 绕过 / 关闭 / 降级?"
   每环列出 failures(已知失效模式)。

⑤ 场景降实例 (Scenarios as Instances)
   具体部署/场景是这条链的实例,不是分类主干。
   每个实例:定位它的"根"是哪种,该实例侧重哪些 failures。
```

## 统一 JSON 结构 (所有机制模型遵循)

```json
{
  "model_id": "<mechanism>-trust-model",
  "version": "x.y",
  "title": "...",
  "core_principle": "本质 + 最致命的根因在哪一环(第①③步产物)",
  "invariant": "这个机制保证的唯一不变量(第①步)",
  "essence_chain": {
    "_doc": "本质过程链,逐环对抗",
    "links": [
      {
        "stage": 1,
        "name": "<这一环的名字, 通常 stage1=根/源头>",
        "essence": "这一环本质保证什么",
        "question": "这一环能否被攻击者控制/伪造/绕过/关闭?",
        "anchor_types": [ "仅 stage1(根)有: 列出可能的根类型 + 各自 root_risk" ],
        "failures": [ "这一环的已知失效模式" ]
      }
    ]
  },
  "scenarios": {
    "_doc": "本质链的场景实例 (第⑤步)",
    "instances": [
      { "id": "...", "name": "...", "typical_root": "...",
        "root_focus": "该实例审计重心(盯哪个根)", "key_failures": [...] }
    ]
  },
  "audit_method": { "steps": [ "枚举实例→定位根→逐环审→重点盯根/源头→记录现状→回归对比" ] }
}
```

## 已建模 / 待建模

| 机制 | 不变量 | 根/源头(最脆弱环) | 模型文件 | 状态 |
|---|---|---|---|---|
| **认证鉴权 (auth/authz)** | 建立身份信任 | 信任根(network-position/upstream-assertion 最脆弱) | `auth-trust-taxonomy.json` | ✅ |
| **注入防护 (injection/input_validation)** | 维持数据≠代码的边界 | 污点源(source 漏识别)+ 边界(barrier 不完整) | `injection-boundary-model.json` | ✅ |
| **隔离 (isolation)** | 维持边界不被跨越 | 强制点(enforcement point 可绕/不覆盖) | `isolation-boundary-model.json` | ✅ |
| **加密 (encryption)** | 密钥锚定的机密性/完整性 | 密钥(生成弱/存储泄露)— 不在算法 | `encryption-key-model.json` | ✅ |
| **限流 (rate_limit)** | 资源消耗受控 | 计数标识(key 可伪造绕过)+ fail-open | `ratelimit-audit-contentfilter-models.json` | ✅ |
| **审计 (audit)** | 行为可追溯不可抵赖 | 完整性根(可篡改/删除)+ 覆盖漏记 | `ratelimit-audit-contentfilter-models.json` | ✅ |
| **内容过滤 (content_filter)** | 危险内容不通过 | fail模式(fail-open)+ 拦截覆盖漏旁路 | `ratelimit-audit-contentfilter-models.json` | ✅ |
| **敏感数据暴露 (data_exposure)** | 敏感数据可见范围受控 | 敏感源漏标 + 出口未覆盖(注入的对偶) | `data-exposure-flow-model.json` | ✅ |
| **检测机制元模型 (detection_meta)** | source→sink 可达且无阻断的判定 | 引擎盲区(逻辑/越权/agent → AI补) | `detection-mechanism-essence.json` | ✅ |
| **Agent 记忆 (agent_memory)** | 记忆可信且可控可回滚 | 写入门槛(谁能写)+ 来源信任级 | `agent-memory-model.json` | ✅ |
| **Agent 沙箱 (agent_sandbox)** | 受控执行不跨边界 | 能力授予默认值 + 边界强制完整性 | `agent-sandbox-model.json` | ✅ |
| **Agent 动作控制 (agent_action)** | 动作反映真实意图 | 意图来源(注入劫持)+ 高危强制门 | `agent-action-control-model.json` | ✅ |

## 提炼新机制时(SOP)

当狩猎中识别到一类新的安全机制,且现有模型覆盖不了:

1. 跑五步配方,先写出 invariant(逼自己回答"它本质保证什么")。
2. 画 essence_chain(过程链),标出哪一环是根/源头。
3. 列每环 failures + 场景实例。
4. 存为 `<mechanism>-trust-model.json`,更新本 README 的表格。
5. 在 `security_profile.py` 的 record_mechanism 里,新机制的 trust_relationship 映射到新模型的 scenario id。

> 铁律:**不准按"场景/类型"建主干**(那是实例)。主干必须是"不变本质链"。审计重心永远先放在"根"和"源头第一环"。

## 攻击方法模型(防守模型的对偶)

13 类是**防守视角**(机制本质:信任怎么建立、边界怎么维持)。用同一本质链方法,从**攻击视角**提炼了一个对偶模型:

| 模型 | 不变量 | 根/源头(最关键环) | 文件 | 状态 |
|---|---|---|---|---|
| **攻击方法 (attack-method)** | 找到让某信任假设不再成立的输入路径并接地证明 | **信任假设识别**(找错假设→全白费) | `attack-method-model.json` | ✅ |

攻击 4 环链与防守逐环对偶:
- stage1 **信任假设识别** ↔ 防守的"信任根/污点源/边界假设"
- stage2 **可达性建立** ↔ 防守的"传播链/强制点覆盖"
- stage3 **打破构造** ↔ 防守的"barrier/校验"(known-pattern=hunter / assumption-driven=researcher 无径之径)
- stage4 **接地验证** ↔ 防守的"验证完整性"(换思路证伪防误报)

`scenarios.instances` 是攻击面对偶映射表(ATK-auth↔auth、ATK-injection↔injection……),每个实例告诉攻击者"打这类机制该盯哪个信任假设"。`wujing_protocol` 是研究员专用的无径之径协议(避开系统已记录的传统方法,从假设反推新路径)。

加载:`security_profile.load_attack_model()` / `attack_model_for_mechanism(category)`;CLI `hunt-attack-model [-m 机制] [--wujing]`。
