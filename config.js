/* Configuração pública do Supabase para o R@dar.
   Use somente a Publishable key (sb_publishable_...) do projeto.
   NUNCA coloque aqui a service_role key ou uma senha do banco. */
(() => {
  const SUPABASE_URL = 'https://ltwsnmevoxggnpqyuvvf.supabase.co';
  const SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_-xb34CSrfylLlQM_tXmtVQ_yJbDF_BH';

  if (!window.supabase?.createClient || !SUPABASE_PUBLISHABLE_KEY || SUPABASE_PUBLISHABLE_KEY.startsWith('COLE_')) {
    window.__supabaseClient = null;
    console.warn('R@dar: preencha SUPABASE_PUBLISHABLE_KEY em src/config.js.');
    return;
  }

  window.__supabaseClient = window.supabase.createClient(
    SUPABASE_URL,
    SUPABASE_PUBLISHABLE_KEY,
    { auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true } }
  );
})();
