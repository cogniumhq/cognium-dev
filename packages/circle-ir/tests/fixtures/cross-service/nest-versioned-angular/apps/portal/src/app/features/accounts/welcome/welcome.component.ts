import { Component, OnInit } from '@angular/core';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';
import { AccountsService } from '../services/accounts.service';

@Component({
  selector: 'app-welcome',
  template: `
    <div [innerHTML]="welcome"></div>
    <div [innerHTML]="notice"></div>
  `,
})
export class WelcomeComponent implements OnInit {
  welcome: SafeHtml = '';
  notice: SafeHtml = '';

  constructor(private accounts: AccountsService, private sanitizer: DomSanitizer) {}

  ngOnInit(): void {
    this.accounts.welcomeText('guest').subscribe(text => {
      this.welcome = this.sanitizer.bypassSecurityTrustHtml(text);
    });
    this.accounts.notice().subscribe(text => {
      this.notice = this.sanitizer.bypassSecurityTrustHtml(text);
    });
  }
}
