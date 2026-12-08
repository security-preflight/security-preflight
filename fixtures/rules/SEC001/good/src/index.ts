export default { async fetch(request, env) { return new Response(env.STRIPE_SECRET_KEY ? 'ok' : 'no') } }
