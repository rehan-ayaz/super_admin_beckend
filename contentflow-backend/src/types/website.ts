import {z} from 'zod';
export const demoKeySchema=z.enum(['example-blog','tech-journal']);
export type DemoKey=z.infer<typeof demoKeySchema>;
export const settingsSchema=z.object({name:z.string().min(1),logo:z.string().min(1).max(4),color:z.string().regex(/^#[0-9a-fA-F]{6}$/),hero:z.string(),intro:z.string(),about:z.string(),contact:z.string().email(),description:z.string()});
export type WebsiteSettings=z.infer<typeof settingsSchema>;
export type Post={slug:string;title:string;summary:string;content:string;published_at:string};
export type DemoContent={slug:DemoKey;websiteId:string;demo:true;settings:WebsiteSettings;posts:Post[]};
