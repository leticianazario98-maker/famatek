export async function onRequest(context) {
  try {
    const { env } = context;

    const result = await env.DB
      .prepare("SELECT 1 AS teste")
      .first();

    return Response.json({
      api: "OK",
      banco: result.teste === 1 ? "OK" : "ERRO",
      senha_configurada: !!env.STORE_PASSWORD
    });

  } catch {
    return Response.json({
      api: "OK",
      banco: "ERRO"
    }, { status: 500 });
  }
}
