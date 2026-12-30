export function validAdministratorUsername(value) {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9._-]{2,63}$/.test(value);
}

export function validateAdministratorCredential(value, expectedUsername) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== 2 ||
      !validAdministratorUsername(value.administratorUsername) ||
      value.administratorUsername !== expectedUsername ||
      typeof value.administratorPasswordHash !== 'string' ||
      !/^scrypt-v2:[a-f0-9]{32}:[a-f0-9]{128}$/.test(value.administratorPasswordHash)) {
    throw Error('Invalid administrator credential input');
  }
  return value;
}

// Only the schema subprocess reads this bounded, one-use private pipe.
// Never echo parse errors or raw input, even on malformed input.
export async function readAdministratorCredential(stream, expectedUsername) {
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of stream) {
      const data = Buffer.from(chunk);
      size += data.length;
      if (size > 1024) throw Error('Credential input too large');
      chunks.push(data);
    }
    const data = Buffer.concat(chunks);
    try {
      return validateAdministratorCredential(JSON.parse(data.toString('utf8')), expectedUsername);
    } finally {
      data.fill(0);
    }
  } catch {
    throw Error('Invalid administrator credential input');
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

export async function seedAdministrator(client, site, credential, legacyHash) {
  const name = site.ownerName || site.name + ' Owner';
  const email = site.email.toLowerCase();
  if (!credential) {
    return (await client.query("INSERT INTO users(name,email,password_hash,role,status) VALUES($1,$2,$3,'admin','active') RETURNING id",[name,site.email,await legacyHash()])).rows[0];
  }
  validateAdministratorCredential(credential, site.administratorUsername);
  return (await client.query("INSERT INTO users(name,email,username,password_hash,role,status) VALUES($1,$2,$3,$4,'admin','active') RETURNING id",[name,email,credential.administratorUsername,credential.administratorPasswordHash])).rows[0];
}

export async function verifyAdministratorSeed(client, site, credential) {
  validateAdministratorCredential(credential, site.administratorUsername);
  const result = await client.query("SELECT id FROM users WHERE email=$1 AND username=$2 AND password_hash=$3 AND role='admin' AND status='active'",[site.email.toLowerCase(),credential.administratorUsername,credential.administratorPasswordHash]);
  if (result.rowCount !== 1) throw Error('Administrator seed mismatch; refusing overwrite');
}