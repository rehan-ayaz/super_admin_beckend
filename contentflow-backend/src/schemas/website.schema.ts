import {z} from 'zod';

// Existing legacy registry and demo fixture payloads are deliberately retained.
export const createSchema=z.object({name:z.string().trim().min(2).max(120),slug:z.string().trim().toLowerCase().regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/).max(63),ownerEmail:z.email().max(254).transform(x=>x.toLowerCase()),hostname:z.string().trim().toLowerCase().regex(/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/).optional().or(z.literal('')),template:z.literal('contentflow-full-v1').default('contentflow-full-v1'),ownerName:z.string().trim().max(120).default(''),color:z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#145c43'),demo:z.boolean().default(false)}).strict();
import {strongMasterPassword} from '../security/master-password-policy.js';
export const submittedCreateSchema=z.object({
 name:z.string().trim().min(2).max(60).regex(/^[\p{L}\p{N}][\p{L}\p{M}\p{N} .,&'!()_+-]{1,59}$/u),
 ownerEmail:z.string().trim().toLowerCase().pipe(z.email().max(254)),
 administratorUsername:z.string().trim().toLowerCase().regex(/^[a-z0-9][a-z0-9._-]{2,63}$/),
 administratorPassword:z.string().max(128).refine(strongMasterPassword,'Strong administrator password required'),
 template:z.literal('contentflow-full-v1').default('contentflow-full-v1'),
 slug:z.string().trim().toLowerCase().regex(/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/).max(63).optional(),
}).strict();
export const websiteCreateRequestSchema=z.union([submittedCreateSchema,createSchema]);
export type SubmittedCreate=z.infer<typeof submittedCreateSchema>;
export const retryCredentialSchema=z.object({administratorPassword:z.string().min(1).max(128)}).strict();
