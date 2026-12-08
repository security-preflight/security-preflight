const STRIPE_KEY = '{{FAKE:stripe_live}}'
export default { async fetch(request, env) { return new Response(STRIPE_KEY ? 'ok' : 'no') } }
