import { Controller, Get, Query } from '@nestjs/common';

@Controller('health')
export class HealthController {
  @Get()
  status(@Query('probe') probe: string): string {
    return `ok ${probe}`;
  }
}
