import { createContext, useContext } from 'react';
import type {
  AuthLoginData,
  AuthSessionData,
  UserPublicDto,
  VerifyTotpData,
} from '@/types/api';

export type AuthStatus = 'loading' | 'unauthenticated' | 'pending_totp' | 'authenticated';

export interface AuthContextValue {
  status: AuthStatus;
  user: UserPublicDto | null;
  session: AuthSessionData['session'] | null;
  refreshSession: () => Promise<void>;
  login: (identifier: string, password: string) => Promise<AuthLoginData>;
  verifyTotp: (code: string) => Promise<VerifyTotpData>;
  logout: () => Promise<void>;
  updateUser: (updater: (prev: UserPublicDto | null) => UserPublicDto | null) => void;
  forceUnauthenticated: () => void;
}

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return ctx;
}
