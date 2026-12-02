import { Module } from '@nestjs/common';
import { AccountsController } from './accounts/accounts.controller';
import { HealthController } from './health/health.controller';

@Module({ controllers: [AccountsController, HealthController] })
export class AppModule {}
