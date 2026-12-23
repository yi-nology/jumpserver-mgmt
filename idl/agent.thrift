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
