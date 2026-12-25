import NextAuth from "next-auth";
import Credentials from "next-auth/providers/credentials";

const handler = NextAuth({ providers: [Credentials({})] });
export { handler as GET, handler as POST };
