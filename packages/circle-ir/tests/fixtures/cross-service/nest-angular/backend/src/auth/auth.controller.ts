import { Controller, Get, Query } from '@nestjs/common';

@Controller('auth')
export class AuthController {
  @Get('invite/message')
  inviteMessage(@Query('name') name: string): string {
    const greeting = `Welcome, <b>${name}</b>! You have been invited.`;
    return greeting;
  }

  @Get('terms')
  terms(): string {
    return '<p>By joining you accept the <a href="/terms">terms</a>.</p>';
  }

  @Get('invite/count')
  inviteCount(@Query('name') name: string): number {
    return name.length;
  }
}
