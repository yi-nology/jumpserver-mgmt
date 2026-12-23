/*
 * agent —— JumpServer 5.3.0 的 Agent / MCP 审计与个人客户端（只读）。
 *
 * 这三个形状只在 5.3.0+ 的部署上有对应端点；工具在调用前先问能力
 * （CapAgentAudit / CapAgentClients），不在旧版本上打一个必然 404 的请求。
 */
namespace go jmsms

/**
 * 一条 Agent / MCP 会话审计记录（jms_agent_sessions 的一行）。
 *
 * 来自 /terminal/agent/audit/sessions/，需要 terminal.view_agentsession。
 * terminal_session_id 是底层的普通终端会话（如果有）；agent 会话本身的
 * 历史不附属于普通会话列表。
 */
struct AgentSessionAudit {
  1: required string id,
  2: optional string user_id,
  /** 授权这次 Agent 操作的用户（显示串）。 */
  3: optional string user,
  4: optional string org_id,
  /** OAuth 客户端 id（Agent 客户端）。 */
  5: optional string client_id,
  6: optional string asset_id,
  7: optional string asset_name,
  8: optional string asset_address,
  9: optional string account,
  10: optional string account_name,
  11: optional string protocol,
  /** 状态码：awaiting_approval / ready / rejected / closed。 */
  12: optional string status,
  /** 状态的可读名。 */
  13: optional string status_display,
  /** 对应的普通终端会话 id（如果有）。 */
  14: optional string terminal_session_id,
  15: optional string date_created,
  16: optional string date_expires,
}

/**
 * 一条 Agent / MCP 操作审计记录（jms_agent_actions 的一行）。
 *
 * 来自 /terminal/agent/audit/actions/，需要 terminal.view_agentaction。
 * result 是堡垒机记录的原始结果对象，工具层把它压成脱敏后的短文本。
 */
struct AgentActionAudit {
  1: required string id,
  2: optional string session_id,
  3: optional string user_id,
  4: optional string user,
  5: optional string org_id,
  6: optional string client_id,
  7: optional string asset_id,
  8: optional string asset_name,
  9: optional string asset_address,
  10: optional string account,
  11: optional string account_name,
  12: optional string protocol,
  /** 操作类型：connect_asset / execute_command / file_* / open_terminal。 */
  13: optional string kind,
  14: optional string kind_display,
  /** 状态码（accepted / running / succeeded / failed / ...）。 */
  15: optional string status,
  16: optional string status_display,
  17: optional string terminal_session_id,
  18: optional string request_hash,
  /** 堡垒机记的结果摘要（JSON 文本，已截断与脱敏）。 */
  19: optional string result,
  20: optional bool cancel_requested,
  21: optional string date_created,
  22: optional string date_started,
  23: optional string date_finished,
  24: optional string result_expires_at,
}

/**
 * 一个已授权的个人 MCP 客户端（jms_agent_clients_list 的一行）。
 *
 * 来自 /authentication/user-agent-clients/；这是调用者自己的个人列表，
 * 不是管理员视角。
 */
struct AgentClient {
  1: required string id,
  2: optional string name,
  3: optional string client_id,
  /** active / expired。 */
  4: optional string status,
  5: optional string expires_at,
}

/** 登录会话汇总（个人安全概览）：总数 / 当前 / 其他设备。 */
struct LoginSessionSummary {
  1: optional i32 count,
  2: optional i32 current,
  3: optional i32 other,
}

/** 活跃 access key 汇总：数量、超过 unused_days 未使用的数量。 */
struct AccessKeySummary {
  1: optional i32 count,
  2: optional i32 unused_count,
  3: optional i32 unused_days,
}

/** 临时令牌汇总：未验证且未过期的数量、最早到期时间、功能是否开启。 */
struct TempTokenSummary {
  1: optional i32 count,
  2: optional string next_expiry,
  3: optional bool enabled,
}

/** 单一计数（asset_sessions / connection_tokens / ssh_keys / access_tokens）。 */
struct CountSummary {
  1: optional i32 count,
}

/** passkey 汇总：数量、功能是否开启。 */
struct PasskeySummary {
  1: optional i32 count,
  2: optional bool enabled,
}

/** MFA 状态：是否启用、是否已配置可用后端。 */
struct MFASummary {
  1: optional bool enabled,
  2: optional bool configured,
}

/**
 * 个人安全凭据概览（jms_security_overview，5.3.0+）。
 *
 * 来自 /authentication/security-overview/（IsValidUser，只含调用者本人的
 * 元数据，不含任何凭据值）。需要 JumpServer 5.3.0+。
 */
struct SecurityOverview {
  1: optional string generated_at,
  2: optional LoginSessionSummary login_sessions,
  3: optional CountSummary asset_sessions,
  4: optional AccessKeySummary access_keys,
  5: optional TempTokenSummary temp_tokens,
  6: optional CountSummary connection_tokens,
  7: optional CountSummary ssh_keys,
  8: optional PasskeySummary passkeys,
  9: optional CountSummary access_tokens,
  10: optional MFASummary mfa,
}

/** 一类凭据的计数：已启用 / 总数。 */
struct CredentialCount {
  1: optional i32 enabled,
  2: optional i32 total,
}

/**
 * 用户的凭据总览（jms_user_credentials 的一行，5.3.0+）。
 *
 * 来自 /audits/user-credentials/（需要 rbac.view_usercredential）。
 * private_token 只给布尔值，不回凭据本身。
 */
struct UserCredentialOverview {
  1: required string id,
  2: optional string name,
  3: optional string username,
  4: optional bool is_active,
  5: optional CredentialCount ssh_keys,
  6: optional CredentialCount access_keys,
  7: optional CredentialCount passkeys,
  8: optional bool private_token,
}
