export async function verifySession(h, env) {
  const token = (h || '').replace('Bearer ', '')
  if (!token) throw new Error('Unauthorized')
  return env.DB.prepare('SELECT user_id AS userId FROM sessions WHERE token = ?').bind(token).first()
}
