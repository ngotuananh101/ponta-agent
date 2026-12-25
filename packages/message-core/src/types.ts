/**
 * Kieu du lieu cua Message Core (PA-009).
 *
 * Day la mo hinh noi bo dung chung Web + Agent, khong phai giao thuc v1
 * (PA-014 chua chot) va khong phai contract tho cua SDK nao. Adapter
 * (PA-015) chiu trach nhiem dich message cua SDK thanh cac event nay;
 * Web mock (PA-013) phat cung cac event nay.
 */

export type MessageRole = 'user' | 'assistant' | 'system';

export type MessageStatus = 'streaming' | 'completed' | 'failed' | 'cancelled';

export interface TextBlock {
  readonly id: string;
  readonly blockIndex: number;
  readonly firstSeq: number;
  readonly kind: 'text' | 'code' | 'refusal';
  readonly text: string;
  /** Chi co y nghia voi kind 'code'. */
  readonly language?: string;
}

export interface ErrorBlock {
  readonly id: string;
  readonly blockIndex: number;
  readonly firstSeq: number;
  readonly kind: 'error';
  readonly text: string;
  readonly code?: string;
}

export type ToolStatus = 'requested' | 'completed' | 'failed';

export interface ToolUseBlock {
  readonly id: string;
  readonly blockIndex: number;
  readonly firstSeq: number;
  readonly kind: 'tool_use';
  /** null khi tool_result den truoc tool.started (placeholder). */
  readonly name: string | null;
  readonly parentToolUseId?: string;
  /**
   * Input chi duoc parse khi fragment JSON da complete
   * (tool.input-completed, tool.completed hoac final), khong parse giua chung.
   */
  readonly input?: unknown;
  /** Chuoi JSON fragment ghep tu tool.input-delta. */
  readonly inputText: string;
  readonly inputComplete?: boolean;
  readonly inputParseError?: boolean;
  readonly status: ToolStatus;
}

export interface ToolResultBlock {
  readonly id: string;
  readonly blockIndex: number;
  readonly firstSeq: number;
  readonly kind: 'tool_result';
  readonly toolUseId: string;
  readonly output: unknown;
  readonly isError?: boolean;
}

/** Block la duoc giu nguyen, khong render, khong bi final xoa. */
export interface UnknownBlock {
  readonly id: string;
  readonly blockIndex: number;
  readonly firstSeq: number;
  readonly kind: 'unknown';
  readonly raw: unknown;
}

export type MessageBlock =
  TextBlock | ErrorBlock | ToolUseBlock | ToolResultBlock | UnknownBlock;

export interface Message {
  readonly id: string;
  /** Seq cua event dau tien tao message: thu tu chuan trong session. */
  readonly firstSeq: number;
  /** Chi de hien thi, khong quyet dinh thu tu. */
  readonly timestamp?: string | number;
  readonly role: MessageRole;
  readonly status: MessageStatus;
  readonly blocks: readonly MessageBlock[];
  readonly stopReason?: string;
}

/**
 * Trang thai duyet chi la state: core khong tao intent/effect/callback,
 * khong optimistic, khong tu het han theo dong ho. Chi chuyen hop le la
 * pending -> approved | rejected | expired | cancelled.
 */
export type ApprovalStatus =
  'pending' | 'approved' | 'rejected' | 'expired' | 'cancelled';

export type ApprovalDecision = Exclude<ApprovalStatus, 'pending'>;

export interface Approval {
  readonly id: string;
  readonly status: ApprovalStatus;
  readonly toolUseId?: string;
  readonly title?: string;
  readonly detail?: string;
}

/** Block trong ban cuoi cua message.finalized / snapshot. */
export type FinalBlock =
  | {
      id: string;
      blockIndex?: number;
      kind: 'text' | 'code' | 'refusal';
      text: string;
      language?: string;
    }
  | {
      id: string;
      blockIndex?: number;
      kind: 'error';
      text: string;
      code?: string;
    }
  | {
      id: string;
      blockIndex?: number;
      kind: 'tool_use';
      name?: string;
      parentToolUseId?: string;
      input?: unknown;
      inputText?: string;
    }
  | {
      id: string;
      blockIndex?: number;
      kind: 'tool_result';
      toolUseId: string;
      output: unknown;
      isError?: boolean;
    }
  | { id: string; blockIndex?: number; kind: 'unknown'; raw: unknown };

interface EventEnvelope {
  readonly sessionId: string;
  /** Seq tang dan theo phien, bat dau tu 1. Idempotent theo (sessionId, seq). */
  readonly seq: number;
  /** Chi de hien thi, khong quyet dinh thu tu (seq moi la thu tu chuan). */
  readonly timestamp?: string | number;
}

export type MessageEvent =
  | (EventEnvelope & {
      type: 'message.started';
      messageId: string;
      role: MessageRole;
    })
  | (EventEnvelope & {
      type: 'block.delta';
      messageId: string;
      blockId: string;
      blockKind: 'text' | 'code' | 'refusal';
      blockIndex?: number;
      delta: string;
      language?: string;
    })
  | (EventEnvelope & {
      type: 'block.unknown';
      messageId: string;
      blockId: string;
      blockIndex?: number;
      raw: unknown;
    })
  | (EventEnvelope & {
      type: 'message.error';
      messageId: string;
      blockId: string;
      blockIndex?: number;
      text: string;
      code?: string;
    })
  | (EventEnvelope & {
      type: 'message.cancelled';
      messageId: string;
      reason?: string;
    })
  | (EventEnvelope & {
      type: 'message.finalized';
      messageId: string;
      role?: MessageRole;
      blocks: FinalBlock[];
      stopReason?: string;
    })
  | (EventEnvelope & {
      type: 'tool.started';
      messageId: string;
      toolUseId: string;
      name: string;
      parentToolUseId?: string;
      input?: unknown;
    })
  | (EventEnvelope & {
      type: 'tool.input-delta';
      messageId?: string;
      toolUseId: string;
      delta: string;
    })
  | (EventEnvelope & {
      type: 'tool.input-completed';
      messageId?: string;
      toolUseId: string;
    })
  | (EventEnvelope & {
      type: 'tool.completed';
      blockId?: string;
      /** Thieu messageId thi core giu placeholder theo toolUseId trong session. */
      messageId?: string;
      toolUseId: string;
      output: unknown;
      isError?: boolean;
      parentToolUseId?: string;
    })
  | (EventEnvelope & {
      type: 'approval.requested';
      approvalId: string;
      toolUseId?: string;
      title?: string;
      detail?: string;
    })
  | (EventEnvelope & {
      type: 'approval.resolved';
      approvalId: string;
      decision: ApprovalDecision;
    })
  | (EventEnvelope & {
      type: 'snapshot';
      messages: Message[];
      approvals: Approval[];
    });

/**
 * Mot state cho dung mot session. Hai session la hai state doc lap,
 * khong global registry/singleton. Event khac session bi tu choi
 * bang diagnostic session_mismatch, khong mutate state.
 */
export interface MessageState {
  readonly sessionId: string;
  readonly bufferLimit: number;
  readonly bufferMaxBytes: number;
  readonly maxGapSeq: number;
  readonly messages: readonly Message[];
  readonly approvals: readonly Approval[];
  /** Seq lien tuc cuoi cung da ap dung; 0 khi chua ap dung event nao. */
  readonly lastContiguousSeq: number;
  /** Seq lon nhat tung thay, ke ca event bi roi khi tran buffer. */
  readonly highestSeenSeq: number;
  /** True khi co khoang trong seq hoac event da bi roi: can resync/snapshot. */
  readonly needsResync: boolean;
  /** Event den som dang cho lap khoang trong, sap xep theo seq. */
  readonly buffered: readonly MessageEvent[];
  readonly bufferedBytes: number;
  /**
   * Ban chuan hoa cua event da ap dung theo seq, de phan biet duplicate
   * (cung noi dung) voi conflict (cung (sessionId, seq), khac noi dung).
   */
  readonly seen: Readonly<Record<string, string>>;
}

/** Alias: state chinh la session state duy nhat. */
export type SessionState = MessageState;

export type ApplyStatus =
  'applied' | 'duplicate' | 'buffered' | 'conflict' | 'overflow' | 'invalid';

/** Chan doan co cau truc, tach khoi state chinh. */
export interface Diagnostic {
  readonly code:
    | 'invalid_envelope'
    | 'unknown_type'
    | 'invalid_payload'
    | 'conflict'
    | 'resync_required'
    | 'session_mismatch';
  readonly message: string;
  readonly sessionId?: string;
  readonly seq?: number;
  readonly type?: string;
  readonly field?: string;
}

export interface ApplyResult {
  readonly state: MessageState;
  readonly status: ApplyStatus;
  readonly sessionId?: string;
  readonly seq?: number;
  readonly diagnostic?: Diagnostic;
}
