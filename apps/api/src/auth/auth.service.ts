import {
  ConflictException,
  ForbiddenException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { UserRole, UserStatus } from '@prisma/client';
import * as bcrypt from 'bcryptjs';
import type { UserDto } from '../common/dto/contracts';
import { AppConfigService } from '../config/app-config.service';
import { toUserDto } from '../mappers';
import { PrismaService } from '../prisma/prisma.service';
import type { LoginDto } from './dto/login.dto';
import type { RegisterDto } from './dto/register.dto';
import { EmailFlowService } from './email-flow.service';
import { TokenService } from './token.service';

const BCRYPT_ROUNDS = 10;

export function redirectPathForRole(role: UserRole): string {
  return role === UserRole.ADMIN ? '/admin/accounts' : '/matches';
}

export interface RegisterResult {
  user: UserDto;
  /**
   * True when REQUIRE_EMAIL_VERIFICATION is on — the account starts unverified
   * and the client must route to the verification page. False when the flag is
   * off: the account is usable immediately and the client goes straight to login.
   */
  requiresEmailVerification: boolean;
}

export interface LoginResult {
  user: UserDto;
  token: string;
  maxAge: number;
  redirectPath: string;
}

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly tokens: TokenService,
    private readonly emailFlows: EmailFlowService,
    private readonly config: AppConfigService,
  ) {}

  /**
   * Registers a normal USER (role input is never accepted).
   *
   * With REQUIRE_EMAIL_VERIFICATION on, the account starts unverified and a
   * verification mail is sent; re-registering an email that is pending
   * verification never creates a duplicate — it re-enters the verification flow
   * instead (resend honors the cooldown silently).
   *
   * With the flag off, the account is marked verified on creation and no mail
   * is sent, so a deployment without working outbound mail is still usable.
   */
  async register(dto: RegisterDto): Promise<RegisterResult> {
    const requireVerification = this.config.requireEmailVerification;
    const existing = await this.prisma.user.findUnique({ where: { email: dto.email } });
    if (existing) {
      // With verification off, a pending account can simply be logged into,
      // so a duplicate registration is a plain conflict.
      if (existing.emailVerifiedAt || !requireVerification) {
        throw new ConflictException({
          code: 'EMAIL_ALREADY_REGISTERED',
          message: '此 Email 已註冊,請直接登入。',
        });
      }
      // Credentials of the pending account are intentionally left untouched.
      await this.emailFlows.trySendVerification(existing);
      return { user: toUserDto(existing), requiresEmailVerification: true };
    }

    const passwordHash = await bcrypt.hash(dto.password, BCRYPT_ROUNDS);
    const user = await this.prisma.user.create({
      data: {
        email: dto.email,
        passwordHash,
        displayName: dto.displayName,
        role: UserRole.USER,
        status: UserStatus.ACTIVE,
        // Verified up-front when the flag is off — otherwise turning the flag
        // back on later would lock out every account made in the meantime.
        ...(requireVerification ? {} : { emailVerifiedAt: new Date() }),
        profile: { create: {} },
      },
    });
    if (requireVerification) {
      await this.emailFlows.trySendVerification(user);
    }
    return { user: toUserDto(user), requiresEmailVerification: requireVerification };
  }

  async validateAndLogin(dto: LoginDto): Promise<LoginResult> {
    const user = await this.prisma.user.findUnique({ where: { email: dto.email } });
    const invalid = (): never => {
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Invalid email or password',
      });
    };
    if (!user) {
      return invalid();
    }
    if (user.status !== UserStatus.ACTIVE) {
      throw new ForbiddenException({
        code: 'ACCOUNT_DISABLED',
        message: '你的帳號目前無法使用此功能。',
      });
    }
    const ok = await bcrypt.compare(dto.password, user.passwordHash);
    if (!ok) {
      return invalid();
    }
    // Correct credentials but unverified email → no token of any kind is issued.
    // Checked after the password so unauthenticated probing can't detect it.
    // Skipped entirely while REQUIRE_EMAIL_VERIFICATION is off, which also lets
    // accounts left unverified by an earlier broken mail setup log in.
    if (this.config.requireEmailVerification && !user.emailVerifiedAt) {
      throw new ForbiddenException({
        code: 'EMAIL_NOT_VERIFIED',
        message: 'Email 尚未完成驗證,請先完成信箱驗證後再登入。',
      });
    }
    const { token, maxAge } = this.tokens.sign(user);
    return { user: toUserDto(user), token, maxAge, redirectPath: redirectPathForRole(user.role) };
  }

  async getMe(userId: string): Promise<UserDto> {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user) {
      throw new UnauthorizedException({ code: 'UNAUTHORIZED', message: 'Account not found' });
    }
    return toUserDto(user);
  }
}
