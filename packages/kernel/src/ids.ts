import { randomBytes } from 'node:crypto';

declare const ID_BRAND: unique symbol;
type Id<K extends string> = string & { readonly [ID_BRAND]: K };

export type TaskId = Id<'task'>;
export type GoalId = Id<'goal'>;
export type HandleId = Id<'handle'>;
export type SagaId = Id<'saga'>;
export type SkillId = Id<'skill'>;
export type PlaybookId = Id<'playbook'>;
export type AgentId = Id<'agent'>;

const mk = <K extends string>(prefix: string) => (): Id<K> =>
  `${prefix}_${randomBytes(8).toString('hex')}` as Id<K>;

export const newTaskId = mk<'task'>('tsk');
export const newGoalId = mk<'goal'>('gol');
export const newHandleId = mk<'handle'>('hnd');
export const newSagaId = mk<'saga'>('sga');
export const newAgentId = mk<'agent'>('agt');

export const asTaskId = (s: string): TaskId => s as TaskId;
export const asSkillId = (s: string): SkillId => s as SkillId;
export const asPlaybookId = (s: string): PlaybookId => s as PlaybookId;
export const asHandleId = (s: string): HandleId => s as HandleId;
export const asGoalId = (s: string): GoalId => s as GoalId;
