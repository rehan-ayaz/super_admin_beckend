import type {ClientBase} from 'pg';import type {Post} from '../types/website.js';
export async function readPublishedPosts(client:ClientBase):Promise<Post[]>{
 const result=await client.query<Post>("SELECT slug,title,summary,content,to_char(published_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS published_at FROM posts WHERE status=$1 ORDER BY published_at DESC,id DESC",['published']);
 return result.rows;
}
