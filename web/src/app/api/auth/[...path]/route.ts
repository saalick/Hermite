// Mounts Neon Auth at /api/auth/*. Browser-side Better Auth calls land here;
// the handler forwards them to the Managed Auth branch at NEON_AUTH_BASE_URL
// and sets the signed session cookie on the response.
import { neonAuth } from "@/lib/neon-auth";

export const { GET, POST, PUT, DELETE, PATCH } = neonAuth.handler();
