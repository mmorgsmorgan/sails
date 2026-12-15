import { randomUUID } from 'node:crypto';
import {
  audit,
  digest,
  fail,
  fields,
  lockSession,
  newToken,
  requireSession,
  transaction,
} from './identity-security.js';

// Only fetch the fixed GitHub API host. The gist owner ID survives account renames.
async function githubOwner(gist, fetchImpl) {
  if (typeof gist !== 'string' || !/^[a-f0-9]{32}$/i.test(gist))
    throw fail(400, 'Enter the 32-character gist ID.');
  let response;
  try {
    response = await fetchImpl('https://api.github.com/gists/' + gist, {
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Rails-social-verification' },
    });
  } catch {
    throw fail(503, 'GitHub could not be reached. Try again.');
  }
  if (!response.ok) throw fail(response.status === 404 ? 404 : 503, 'GitHub could not read this gist.');
  const data = await response.json();
  const file = data.files?.['rails-account.txt'];
  if (
    !Number.isSafeInteger(data.owner?.id) ||
    data.owner.id <= 0 ||
    !file ||
    file.truncated ||
    file.size > 256 ||
    typeof file.content !== 'string' ||
    typeof data.owner.login !== 'string'
  )
    throw fail(400, 'The gist must contain your Rails verification file.');
  return { subject: String(data.owner.id), name: data.owner.login, proof: digest(file.content.trim()) };
}

export function registerGithub(router, deps) {
  const session = requireSession(deps);
  router.post('/identities/github/challenge', session, async (req, res) => {
    fields(req.body, []);
    const code = 'Verify my GitHub account for Rails at ' + deps.config.appOrigin + ' ' + newToken();
    await deps.pool.query(
      "UPDATE rails_sessions SET github_challenge=$2,github_expires=now()+interval '10 minutes' WHERE id=$1",
      [req.auth.sessionId, digest(code)],
    );
    res.json({ code });
  });
  router.post('/identities/github/verify', session, async (req, res) => {
    const { gistId } = fields(req.body, ['gistId']);
    const owner = await githubOwner(gistId, deps.githubFetch || fetch);
    await transaction(deps.pool, async (db) => {
      await lockSession(db, req.auth);
      const used = await db.query(
        `UPDATE rails_sessions SET github_challenge=NULL,github_expires=NULL WHERE id=$1
        AND github_challenge=$2 AND github_expires>now() RETURNING id`,
        [req.auth.sessionId, owner.proof],
      );
      if (!used.rowCount) throw fail(403, 'This gist does not match the current verification code.');
      const id = randomUUID();
      const added = await db.query(
        `INSERT INTO rails_identities(id,user_id,platform,external_user_id,username,source)
        VALUES($1,$2,'github',$3,$4,'github-gist') ON CONFLICT DO NOTHING RETURNING id`,
        [id, req.auth.userId, owner.subject, owner.name],
      );
      if (!added.rowCount)
        throw fail(409, 'This GitHub account or Rails profile already has a connection.');
      await audit(db, req, req.auth.userId, 'identity.linked', id);
    });
    res.sendStatus(204);
  });
}
