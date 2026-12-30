import {z} from 'zod';
import {settingsSchema} from '../types/website.js';

export const setupSchema = settingsSchema.extend({
 name: z.string().trim().min(2).max(120),
 logo: z.string().trim().min(1).max(4),
 hero: z.string().trim().min(1).max(180),
 intro: z.string().trim().max(1200),
 about: z.string().trim().max(5000),
 contact: z.email().max(254).or(z.literal('')),
 description: z.string().trim().max(320),
 menu: z.string().regex(/^(?:blog,)?(?:about,)?contact$|^(?:blog,)?about$|^blog$|^$/)
}).strict();

export const articleSchema = z.object({
 slug: z.string().max(100).regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/),
 title: z.string().trim().min(1).max(160),
 summary: z.string().trim().max(400),
 content: z.string().trim().min(1).max(12000)
}).strict();

export type Setup = z.infer<typeof setupSchema>;
export type Article = z.infer<typeof articleSchema>;
