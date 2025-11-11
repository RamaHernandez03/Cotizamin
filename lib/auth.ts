// lib/auth.ts
import { PrismaAdapter } from "@next-auth/prisma-adapter";
import CredentialsProvider from "next-auth/providers/credentials";
import GoogleProvider from "next-auth/providers/google";
import prisma from "@/lib/prisma";
import { compare } from "bcryptjs";
import { NextAuthOptions, getServerSession } from "next-auth"; 
import { JWT } from "next-auth/jwt";
import { Session } from "next-auth";

export const authOptions: NextAuthOptions = {
  adapter: PrismaAdapter(prisma),

  providers: [
    // 1) Email + password
    CredentialsProvider({
      name: "credentials",
      credentials: {
        email: { label: "Email", type: "email" },
        password: { label: "Contraseña", type: "password" },
      },
      async authorize(credentials) {
        if (!credentials?.email || !credentials?.password) return null;

        const email = credentials.email.trim().toLowerCase();
        const user = await prisma.cliente.findUnique({ where: { email } });
        if (!user || !user.password) return null;

        const isValid = await compare(credentials.password, user.password);
        if (!isValid) return null;

        // 🚫 BLOQUEAR si NO verificó el email
        if (!user.email_verificado) {
          // (opcional) disparamos reenvío automático del link
          try {
            const baseUrl =
              process.env.NEXTAUTH_URL ||
              process.env.NEXT_PUBLIC_APP_URL ||
              "http://localhost:3000";
            await fetch(`${baseUrl}/api/register/resend`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ email }),
              cache: "no-store",
            }).catch(() => {});
          } catch {}
          // Mostrar mensaje claro en /login
          throw new Error("Debes verificar tu correo. Te enviamos un enlace de verificación.");
        }

        return {
          id: user.id_cliente,
          nombre: user.nombre,
          email: user.email,
          ruc: user.ruc ?? null,
          telefono: user.telefono ?? null,
          ruc_locked: user.ruc_locked,
          email_verificado: user.email_verificado?.toISOString() ?? null,
        } as any;
      },
    }),

    // 2) Google OAuth
    GoogleProvider({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
      // Evita "OAuthAccountNotLinked" si ya existía el email
      allowDangerousEmailAccountLinking: true,
    }),
  ],

  session: {
    strategy: "jwt",
    maxAge: 30 * 60,
    updateAge: 5 * 60,
  },

  pages: {
    signIn: "/login",
  },

  callbacks: {
    /**
     * Crear/actualizar Cliente cuando entra por Google.
     */
// En lib/auth.ts dentro de `callbacks: { ... }`
async signIn({ user, account }) {
  if (account?.provider === "google") {
    const email = user.email?.trim().toLowerCase();
    if (!email) return false;

    await prisma.$transaction(async (tx) => {
      const cliente = await tx.cliente.findUnique({ where: { email } });

      if (!cliente) {
        // Alta por Google: NO usamos user.name para razón social
        await tx.cliente.create({
          data: {
            nombre: "Pendiente de razón social", // ← no pisamos con user.name
            apoderado: user.name ?? null,        // ← guardamos el nombre de Google aquí
            email,
            ruc: null,
            ruc_locked: false,
            email_verificado: new Date(),
          },
        });
      } else {
        const updates: Record<string, any> = {};

        // ❌ No tocar la razón social (cliente.nombre) con el nombre de Google
        // if (user.name && user.name !== cliente.nombre) updates.nombre = user.name;

        // Completar apoderado si está vacío
        if (!cliente.apoderado && user.name) updates.apoderado = user.name;

        // Marcar verificado si faltaba
        if (!cliente.email_verificado) updates.email_verificado = new Date();

        if (Object.keys(updates).length > 0) {
          await tx.cliente.update({ where: { email }, data: updates });
        }
      }

      // Limpia tokens de verificación viejos del mismo email
      await tx.verificationToken.deleteMany({ where: { identifier: email } }).catch(() => {});
    });

    return true;
  }
  return true;
},

    /**
     * JWT: hidratar SIEMPRE desde Cliente (login, trigger=update, o si ya hay email en token).
     */
    async jwt({ token, user, trigger }) {
      if (user?.email) token.email = user.email as string;

      if (trigger === "update" || user || token.email) {
        const email = token.email as string | undefined;
        if (email) {
          // callbacks.jwt
const cliente = await prisma.cliente.findUnique({
  where: { email },
  select: {
    id_cliente: true,
    nombre: true,
    apoderado: true,          // ← AÑADIR
    ruc: true,
    telefono: true,
    ruc_locked: true,
    email_verificado: true,
  },
});
if (cliente) {
  token.id = cliente.id_cliente;
  token.nombre = cliente.nombre;
  token.apoderado = cliente.apoderado ?? null; // ← ya funciona
  token.ruc = cliente.ruc ?? null;
  token.telefono = cliente.telefono ?? null;
  token.ruc_locked = cliente.ruc_locked;
  token.email_verificado = cliente.email_verificado
    ? cliente.email_verificado.toISOString()
    : null;
}

        }
      }

      return token;
    },

    /**
     * Session: exponer campos de Cliente en session.user
     */
    async session({ session, token }) {
  if (session.user) {
    const u = session.user as any;
    u.id = (token.id as string) ?? null;
    u.nombre = (token.nombre as string) ?? null;
    u.apoderado = (token.apoderado as string | null) ?? null; // ← FIX
    u.ruc = (token.ruc as string | null) ?? null;
    u.telefono = (token.telefono as string | null) ?? null;
    u.ruc_locked = Boolean(token.ruc_locked);
    u.email_verificado = (token.email_verificado as string | null) ?? null;
  }
  return session;
},
  },

  secret: process.env.NEXTAUTH_SECRET,
};

export type SessionCliente = {
  id: string;
  email: string | null;
  nombre: string | null;
  apoderado: string | null;  // ← NUEVO
  ruc: string | null;
  telefono: string | null;
  ruc_locked: boolean;
  email_verificado: string | null;
};

export async function getSessionUser(): Promise<SessionCliente> {
  const session = await getServerSession(authOptions);
  const u = session?.user as any;

  if (!u?.id) {
    // 401 explícito para API Routes (lo podés cambiar por return null si preferís)
    throw new Error("Not authenticated");
  }

  return {
  id: u.id as string,
  email: session?.user?.email ?? null,
  nombre: u.nombre ?? null,
  apoderado: u.apoderado ?? null, // ← añadir
  ruc: u.ruc ?? null,
  telefono: u.telefono ?? null,
  ruc_locked: Boolean(u.ruc_locked),
  email_verificado: (u.email_verificado as string | null) ?? null,
};
}