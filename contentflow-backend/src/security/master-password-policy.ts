// Same strong-only policy as the pinned master CMS password-policy.ts.
// Keep existing Super Admin login password validation separate.
const common = new Set([
  "password", "password1", "password123", "password1234", "1234567890",
  "123456789012", "qwerty123", "qwerty12345", "admin123", "admin123456",
  "letmein", "welcome123", "iloveyou", "changeme", "administrator",
  "contentflow", "contentflow123", "abc123456", "passw0rd", "0000000000"
]);
export function strongMasterPassword(value:string):boolean{
 if(typeof value!=='string'||value.length<10||value.length>128||/[\x00-\x1f\x7f]/.test(value))return false;
 const canonical=value.toLowerCase().replace(/[^a-z0-9]/g,'');
 if(common.has(canonical)||/^(?:password|passw0rd|admin|qwerty|welcome|letmein|changeme|contentflow)[a-z]{0,3}[0-9]{0,8}$/.test(canonical))return false;
 const letters=canonical.replace(/[0-9]/g,'');
 const sequences=["abcdefghijklmnopqrstuvwxyz","zyxwvutsrqponmlkjihgfedcba","qwertyuiopasdfghjklzxcvbnm","mnbvcxzlkjhgfdsa poiuytrewq".replace(/ /g,"")];
 if(letters.length>=6&&sequences.some(s=>s.includes(letters)))return false;
 if(new Set([...value]).size<6||/^(.{1,4})\1+$/u.test(value)||/^(?:0123456789|1234567890|9876543210)+$/.test(canonical))return false;
 const count=Number(/[a-z]/.test(value))+Number(/[A-Z]/.test(value))+Number(/[0-9]/.test(value))+Number(/[^a-zA-Z0-9\s]/.test(value));
 const words=value.trim().split(/\s+/u);
 return value.length>=16&&count>=3||value.length>=22&&words.length>=4&&new Set(words.map(w=>w.toLowerCase())).size>=4;
}
