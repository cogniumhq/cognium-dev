import { Controller, Get, Query } from '@nestjs/common';

@Controller('accounts')
export class AccountsController {
  @Get('welcome/text')
  welcomeText(@Query('handle') handle: string): string {
    return `<p>Hello <b>${handle}</b>, welcome back.</p>`;
  }

  @Get('notice')
  notice(): string {
    return '<p>Maintenance window on Sunday.</p>';
  }
}
