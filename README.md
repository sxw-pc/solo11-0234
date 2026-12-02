# 集群升阶兼容闸台

基础设施 / 云原生离线业务系统。Python 标准库与 SQLite 即可运行，不需要集群或云凭据。

## 三个业务入口

- `inventory` 记录节点架构、故障域、版本代际和 API 使用事实。观测过期、能力缺失或仍在使用废弃 API 时，节点不能进入升级波次。低代次扫描不能覆盖新事实。
- `migration` 比较旧新 API 配置的有效行为，记录工作负载配置基线、迁移结论和回滚锚点。迁移成功更新 API 使用状态，失败冻结波次；回滚恢复配置与旧 API 引用。
- `wave` 固定目标版本、父波次及故障域预算。释放时使用节点持久化的故障域；完成时要求同一节点代际和目标版本的健康探针。

三个入口各有状态表、独立命令、正常和失败样例。决定及其输入、版本存入 `evidence`；`replay` 从事件重建业务表并逐表比较。

## 真实承载关系与可撤销承载租约（`placement`）

`inventory.verify` 与 `wave.release` 不再把“别处仍有一条 observed 旧接口使用”当作所有节点共同的停机理由，而是按**节点 × 真实副本**判定承载关系。承载结论只来自持久化事实：节点代次（`nodes`）、调度器实际绑定回执（`placement_bindings`，带每副本调度代次锁与全局事件序号）、工作负载接口使用观测（`api_usage` 的 `replica/node_id`）、迁移配置版本（`workload_configs`/`migrations` 与租约的 `config_version/migration_id`  linkage）。验证或释放请求只指定被检节点，不能自报节点名单。

`cloudlab/placement.py` 用 `placement_leases` 把三类证据连成一条可撤销租约：调度迁移意向（`intent`）→ 目的节点接纳权（`admit`/`approve`）→ 绑定回执（`bind`/`unbind`）与旧副本真实停止/恢复证明（`proof kind=stopped|recovered`）。`evaluate_node` 先按 `(报告分钟, 全局序号)` 折叠同一真实副本的回执/证明得到当前承载节点，再与未终结租约的意向/接纳风险取并集：

- 意向已签发但回执/证明未到（含回执迟到、物理恢复先于回执）时，目的节点在 `wave.release` 起步点即被 `lease_intent` 阻断；第 12 分钟的干净验证快照不能作为第 13 分钟释放凭据。
- 债务跟随副本身份而非工作负载名：重启、漂移、跨节点双副本各自定位；同一分钟的对立事实按全局持久化序号定序，不会因两张表各自的 rowid 撞序而放过最新事实。
- 无可定位证据的副本使用按 fail-closed 阻断；租约 `cancel`/`revoke` 或接纳被拒后，若仍有回执/证明/observed 使用，承载节点继续被阻断。
- 迁移成功把使用置为 `migrated` 后各节点放行；拒绝保持波次冻结；回滚恢复 `observed` 后同一承载节点重新阻断，`evidence` 中的历史验证/释放决定原样保留。

两种值班长批准的合法路径都被支持且产出不同边界：先迁接口（`migration.verify` GOOD，配置版本改变，旧负载留在原节点，甲乙均可释放）；或先把旧副本经租约蓝绿撤离到本轮不升级的隔离节点（目的端恢复证明先于源端停止证明，重叠期双端均阻断，撤离完成后仅源节点放行，隔离节点持续阻断，迁移配置不变）。

`placement` 也是独立入口，支持 `python -m cloudlab placement --fixture <json>`，其决定同样进入 `evidence`，`replay` 的模块表需包含 `placement`。验收测试见 `tests/test_placement_verify.py`。

## 运行

在仓库根目录执行：

```sh
python -m cloudlab demo --db demo.sqlite
python -m cloudlab report --db demo.sqlite
python -m cloudlab replay --db demo.sqlite
python -m unittest discover -s tests -v
```

单入口样例：

```sh
python -m cloudlab inventory --db isolated.sqlite --fixture fixtures/inventory_ok.json
python -m cloudlab inventory --db isolated.sqlite --fixture fixtures/inventory_fail.json
python -m cloudlab migration --db isolated.sqlite --fixture fixtures/migration_ok.json
python -m cloudlab wave --db isolated.sqlite --fixture fixtures/wave_ok.json
```

`migration_ok` 的回滚锚点与 `wave_ok` 的释放步骤引用 `inventory_ok` 创建的节点。按上面的顺序使用同一个新数据库，或运行 `demo`。每个入口另有对应的 `_fail.json`；命令返回具体决定和阻断原因。

## 可复现的交互

1. 已迁移的废弃 API 引用不再阻断节点验证；回滚后重新进入阻断清单。
2. 同一故障域的第二台节点在预算为一时不能释放升级，即使请求伪造地域或扩大预算。
3. 升级释放占用预算，目标版本健康探针通过后才可完成；失败探针、节点重建或无效回滚锚点均保留阻断证据。
