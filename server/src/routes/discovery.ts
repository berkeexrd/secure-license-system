import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import type { ServerContext } from '../types.js';

const crlParamsSchema = z.object({
  idOrSlug: z.string().trim().min(1).max(128),
});

export function registerDiscoveryRoutes(app: FastifyInstance, ctx: ServerContext): void {
  // GET /.well-known/jwks.json — RFC 7517/8037 OKP Ed25519 JWKS
  app.get('/.well-known/jwks.json', async (_request: FastifyRequest, reply: FastifyReply) => {
    const jwks = ctx.core.signingKeys.getJwks();
    return reply
      .code(200)
      .header('Cache-Control', 'public, max-age=300')
      .header('Content-Type', 'application/json; charset=utf-8')
      .send(jwks);
  });

  // GET /api/v1/products/:idOrSlug/crl — Ed25519-signed Certificate Revocation List
  app.get(
    '/api/v1/products/:idOrSlug/crl',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const { idOrSlug } = crlParamsSchema.parse(request.params);
      const crl = ctx.core.licenses.buildProductCrl(idOrSlug, 3600);
      return reply
        .code(200)
        .header('Cache-Control', 'public, max-age=60')
        .header('Content-Type', 'application/json; charset=utf-8')
        .send(crl);
    },
  );
}
