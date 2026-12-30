import { config } from '../config/environment.js';import { openRegistry } from '../database/connection.js';
const c=config(), r=openRegistry(c);try{r.migrate();console.log('Registry migrations applied.');}finally{r.close();}
