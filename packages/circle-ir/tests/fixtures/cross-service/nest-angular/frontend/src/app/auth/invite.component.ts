import { Component, OnInit } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';
import { AuthService } from './auth.service';

@Component({
  selector: 'app-invite',
  template: `
    <div [innerHTML]="message"></div>
    <div [innerHTML]="terms"></div>
    <div [innerHTML]="count"></div>
    <div [innerHTML]="banner"></div>
  `,
})
export class InviteComponent implements OnInit {
  message: SafeHtml = '';
  terms: SafeHtml = '';
  count: SafeHtml = '';
  banner: SafeHtml = '';

  constructor(
    private authService: AuthService,
    private route: ActivatedRoute,
    private sanitizer: DomSanitizer,
  ) {}

  ngOnInit(): void {
    const name = 'guest';
    this.authService.getInviteMessage(name).subscribe(message => {
      this.message = this.sanitizer.bypassSecurityTrustHtml(message);
    });
    this.authService.getTerms().subscribe(terms => {
      this.terms = this.sanitizer.bypassSecurityTrustHtml(terms);
    });
    this.authService.getInviteCount(name).subscribe(n => {
      this.count = this.sanitizer.bypassSecurityTrustHtml(`<b>${n}</b>`);
    });
    this.authService.getBanner().subscribe(banner => {
      this.banner = this.sanitizer.bypassSecurityTrustHtml(banner);
    });
  }
}
