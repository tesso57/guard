import { z } from "zod";

const AskAnswerSchema = z.object({
  id: z.number().int().positive(),
  question: z.string(),
  answer: z.string(),
});
export type AskAnswer = z.infer<typeof AskAnswerSchema>;

export const MAX_ATTACHED_FILES = 20;

export const ToolCallDataSchema = z.object({
  id: z.string(),
  name: z.string(),
  input: z.record(z.string(), z.unknown()),
});
export type ToolCallData = z.infer<typeof ToolCallDataSchema>;

const Inspection = z.object({
  /** モデル判定に渡す形に整えた入力。 */
  input: ToolCallDataSchema.shape.input,
  sessionId: z.string(),
  cwd: z.string(),
  userMessages: z.array(z.union([z.string(), AskAnswerSchema])),
  history: z.object({
    calls: z.array(ToolCallDataSchema),
    incomplete: z.boolean().optional(),
  }),
  attachments: z.object({
    files: z.record(z.string(), z.string()),
    incomplete: z.boolean().optional(),
  }),
  peers: z.array(ToolCallDataSchema).optional(),
  executionSettings: z.array(z.string()).optional(),
  inputWithheld: z.boolean().optional(),
  fingerprint: z.string(),
  writes: z.array(z.string()),
});
export type Inspection = z.infer<typeof Inspection>;

export const ToolCall = ToolCallDataSchema.extend({
  context: Inspection,
});
export type ToolCall = z.infer<typeof ToolCall>;
