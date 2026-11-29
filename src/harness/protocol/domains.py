"""域表封闭集与判定映射（L0，评审 §2 权限码域表——两封闭表的真源消费端）。

- 两张封闭表（评审 §2）：权限字母 12（判定左列）+ 域名 13（段键）——
  与字母表平权的第二张封闭表，新增字母/域名必须先入此集
  （AF-08 真源纪律：先登记后使用；加载侧 fail-closed 拒载）；
- 冻结保留集（评审 §2.1 3009 行）：冻结时动作字母按保留集置空
  （保留 r,m；其余动作字母全置空）——防"僵尸态还能写账"；
- 判定映射（评审 §7 接回清单：PDP 判定入参按域表映射——动作=权限字母、
  资源=域@路径）：checked 路径词逐一映射 (字母, 域)；词不在映射=默认判定
  (w, self)——审计路由词不经 PEP，映射无关紧要；
- 本模块零 harness 内导入（与 registry 同层纪律，防循环）。
"""

#: 权限字母封闭集（评审 §2 字母表，12 字母：r m w d o x G s c g a y）
PERMISSION_LETTERS: frozenset[str] = frozenset("rmwdoxGscgay")

#: 冻结保留集（评审 §2.1 3009：保留 r,m——读权与元数据轴不受冻结影响，
#: 历史可读原则：任何收回/冻结只关"未来写权"）
FREEZE_RETAINED_LETTERS: frozenset[str] = frozenset("rm")

#: 域名封闭集（评审 §2 域名表，13 域）
DOMAINS: frozenset[str] = frozenset(
    {
        "self",
        "file",
        "tools:mcp",
        "skill",
        "view",
        "delegate",
        "task",
        "unit",
        "batch",
        "git",
        "runtime",
        "audit",
        "all",
    }
)

#: 默认判定（评审 §2 判定映射缺省归位）：写自己的账（self 域 w）——
#: 生成/装配/真值表等自家分片词与未列词统一走此判定
DEFAULT_JUDGEMENT: tuple[str, str] = ("w", "self")

#: checked 路径词 → (动作字母, 域)——评审 §2 域名表各"落此域"行 + 字母行
EVENT_JUDGEMENTS: dict[str, tuple[str, str]] = {
    # unit/batch 治理单元/批次（评审 §2：4003-4006 落此域；中介线专属）
    "4003": ("w", "unit"),
    "4004": ("w", "unit"),
    "4005": ("w", "batch"),
    "4006": ("w", "batch"),
    # runtime 运行时/进程账（评审 §2：4007 落此域）
    "4007": ("w", "runtime"),
    # tools:mcp 工具面（字母 x：tools 段=执行工具）
    "4008": ("x", "tools:mcp"),
    "4009": ("x", "tools:mcp"),
    # task 委派生命周期账本（评审 §2：4010-4017、4021 落此域）
    "4010": ("w", "task"),
    "4011": ("w", "task"),
    "4012": ("w", "task"),
    "4013": ("w", "task"),
    "4014": ("w", "task"),
    "4015": ("w", "task"),
    "4021": ("w", "task"),
    # 字母 s：运行控制 4016/4017（评审 §2：域表依据=中介 view 段持 s）
    "4016": ("s", "view"),
    "4017": ("s", "view"),
    # 字母 o：介入/覆盖他人任务账（评审 §2：4018/2005；仅用户持有，
    # 中介申请走批准链——approval_ref 路径不经 PDP，正是"经批准链落 o 记录"）
    "4018": ("o", "task"),
    # 字母 c：压缩触发（评审 §2：1001 申请/1002 执行）
    "1001": ("c", "self"),
    "1002": ("c", "self"),
}


def event_judgement(event_type: str) -> tuple[str, str]:
    """事件词 → (动作字母, 域)；未映射词走默认判定 (w, self)。"""
    return EVENT_JUDGEMENTS.get(event_type, DEFAULT_JUDGEMENT)
