"""Shared Pydantic request schemas for TakeApart HTTP routes."""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field

from .. import serial_probe


class OpenReq(BaseModel):
    path: str
    proc: str = ""
    base: str = ""
    entry: str = ""


class FwScanReq(BaseModel):
    path: str
    reveal: bool = False


class FwExtractReq(BaseModel):
    path: str
    offset: int = Field(..., ge=0, le=9223372036854775807)
    kind: str = ""
    size: int = Field(0, ge=0, le=9223372036854775807)
    # The key is deliberately passed by path.  The 64-byte secret never travels
    # through JSON, logs, or the browser state.  It is read just before the
    # read-only UBIFS extraction and released with the request.
    key_path: str = ""


class FwDeepReq(BaseModel):
    path: str
    offset: int = Field(0, ge=0, le=9223372036854775807)
    size: int = Field(0, ge=0, le=9223372036854775807)
    max_hits: int = 400


class FwDiffReq(BaseModel):
    path_a: str
    path_b: str
    max_items: int = 400


class PopupTaskRequest(BaseModel):
    popup_task: Optional[str] = Field(None, min_length=36, max_length=36)


class PopupReserveReq(BaseModel):
    role: str = "owner"
    owner_id: str = ""
    kind: str = ""


class PopupLaunchReq(BaseModel):
    kind: str
    path: str = ""
    role: str = "owner"


class PopupStopReq(BaseModel):
    popup_task: str = Field(..., min_length=36, max_length=36)


class ModelOpenReq(PopupTaskRequest):
    path: str


class ModelEditReq(PopupTaskRequest):
    path: str
    out_path: str
    meta: list = []
    meta_delete: list = []
    tensor_rename: list = []
    tensor_delete: list = []


class ModelPatchReq(PopupTaskRequest):
    path: str
    out_path: str
    patches: list = []


class ModelSelfTestReq(PopupTaskRequest):
    path: str
    ref: str = ""


class ModelTestCfgReq(BaseModel):
    enabled: bool = False
    command: str = ""
    threads: int = 4
    ctx: int = 512
    max_tokens: int = 64
    timeout: int = 120


class ModelRunReq(PopupTaskRequest):
    path: str
    prompt: str = ""
    input: str = ""


class SaveReq(BaseModel):
    path: str = ""


class RenameReq(BaseModel):
    ea: int
    name: str


class CommentReq(BaseModel):
    ea: int
    text: str = ""


class LoadReq(BaseModel):
    path: str
    remote: Optional[str] = None
    arch: str = ""


class RunReq(BaseModel):
    args: str = ""
    cwd: str = ""
    stdin: str = ""


class EmuStartReq(BaseModel):
    elf: str
    qemu: str = ""
    port: int = 1234
    sysroot: str = ""


class ProjectCreateReq(BaseModel):
    name: str = ""


class ProjectUpdateReq(BaseModel):
    name: Optional[str] = None
    board: Optional[str] = None
    hwmap: Optional[str] = None
    firmware: Optional[str] = None
    rootfs: Optional[List[str]] = None
    targets: Optional[List[str]] = None
    models: Optional[List[str]] = None
    notes: Optional[str] = None


class PipelineReq(BaseModel):
    board: str = ""
    hwmap: str = ""
    firmware: str = ""
    rootfs: str = ""
    models: List[str] = []
    address_space: Optional[dict] = None
    reg_table: str = ""


class EvidenceVerifyReq(BaseModel):
    evidence_id: str
    verification_status: str
    note: str = ""
    actor: str = "analyst"


class AddressSpaceUpdateReq(BaseModel):
    load_base: str = ""
    runtime_base: str = ""
    bus: str = "cpu-physical"
    mapping_source: str = "analyst_confirmed"
    verification_status: str = "analyst_verified"
    assumptions: List[str] = []


class EvidenceSqliteExportReq(BaseModel):
    name: str = ""
    label: str = ""


class AuthExchangeReq(BaseModel):
    code: str


class PipelineResumeReq(BaseModel):
    allow_changed_inputs: bool = False


class ExtensionRunReq(BaseModel):
    path: str


class PipelineDiffReq(BaseModel):
    left: dict = {}
    right: dict = {}
    max_items: int = 256


class ProjectAttachReq(BaseModel):
    kind: str
    path: str


class BreakReq(BaseModel):
    spec: str


class MemReadReq(BaseModel):
    addr: str
    len: int = 256
    confirm_side_effect: bool = False


class MemWriteReq(BaseModel):
    addr: str
    data: str
    confirm_side_effect: bool = False


class RegWriteReq(BaseModel):
    name: str
    value: str
    confirm_side_effect: bool = False


class EvalReq(BaseModel):
    expr: str


class SettingsReq(BaseModel):
    gdb_cmd: str = ""
    remote: Optional[str] = None
    last_path: str = ""


class PatchReq(BaseModel):
    ea: int
    bytes: str
    file: bool = False


class ExportReq(BaseModel):
    name: str
    text: str


class BreakCondReq(BaseModel):
    number: int
    cond: str = ""


class BreakEnableReq(BaseModel):
    number: int
    enabled: bool = True


class BreakIgnoreReq(BaseModel):
    number: int
    count: int = 0


class WatchReq(BaseModel):
    expr: str
    kind: str = "write"


class ThreadReq(BaseModel):
    id: str


class FrameReq(BaseModel):
    level: int


class DisasmAtReq(BaseModel):
    addr: str
    count: int = 48


class DebugDecompileReq(BaseModel):
    addr: str = ""


class AttachReq(BaseModel):
    pid: int


class FwOffsetReq(BaseModel):
    path: str
    offset: int = Field(0, ge=0, le=9223372036854775807)


class FwStringsReq(BaseModel):
    path: str
    offset: int = Field(0, ge=0, le=9223372036854775807)
    size: int = Field(0, ge=0, le=9223372036854775807)
    min_len: int = 4
    max: int = 3000


class HwMapLoadReq(BaseModel):
    path: str
    offset: int = 0
    apply_static: bool = True


class HwMapCorrelateReq(BaseModel):
    path_a: str = ""
    path_b: str = ""
    offset_a: int = 0
    offset_b: int = 0


class ProbeReq(BaseModel):
    kind: str
    target: str
    adapter: str = "stlink"
    port: int = 3333
    speed: int = 1000
    path: str = ""


class HwOpenReq(BaseModel):
    path: str


class HwCrossReq(BaseModel):
    firmware: str = ""
    rootfs: str = ""


class HwSerialProbeReq(BaseModel):
    port: str = Field(..., min_length=2, max_length=110)
    baud: int = Field(115200, ge=serial_probe.MIN_BAUD, le=serial_probe.MAX_BAUD)
    username: str = Field("", max_length=64)
    password: str = Field("", max_length=128)
    include_dmesg: bool = False
    confirm_read_only: bool = False


class HwViewReq(BaseModel):
    view: str


class McpStartReq(BaseModel):
    name: str


class McpCallReq(BaseModel):
    server: str
    tool: str
    arguments: Optional[dict] = None


class AgentChatReq(PopupTaskRequest):
    text: str
    addr: str = ""
    func: str = ""
    view: str = ""
    ws: str = ""
    hw_comp: str = ""
    hw_net: str = ""
    hw_view: str = ""
    fw_path: str = ""
    fw_dir: str = ""
    scope: str = "current_target"


class AgentConfigReq(BaseModel):
    provider: str = ""
    base_url: Optional[str] = None
    model: Optional[str] = None
    cli_cmd: Optional[str] = None
    api_key: str = ""
    clear_key: bool = False
    max_steps: Optional[int] = None
    request_timeout: Optional[int] = None
    confirm_writes: Optional[bool] = None
    share_full_results: Optional[bool] = None
    ack_disable_guard: bool = False
    ack_share_full_results: bool = False


class AgentTestReq(BaseModel):
    provider: str = ""
    base_url: Optional[str] = None
    model: Optional[str] = None
    cli_cmd: Optional[str] = None
    api_key: str = ""


class AgentApproveReq(BaseModel):
    id: str
    approve: bool = False


class AgentQuickReq(PopupTaskRequest):
    scope: str = "current_target"
    fw_path: str = ""
    fw_dir: str = ""


class UiContextReq(BaseModel):
    ws: str = ""
    addr: str = ""
    func: str = ""
    view: str = ""
    hw_comp: str = ""
    hw_net: str = ""
    hw_view: str = ""
    fw_path: str = ""
    fw_dir: str = ""
    model_path: str = ""


class UiCommandReq(BaseModel):
    action: str
    payload: dict = {}
