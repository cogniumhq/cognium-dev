import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../../environments/environment';

@Injectable({ providedIn: 'root' })
export class AccountsService {
  constructor(private http: HttpClient) {}

  welcomeText(handle: string): Observable<string> {
    return this.http.get(`${environment.apiUrl}/accounts/welcome/text`, {
      params: { handle },
      responseType: 'text',
    });
  }

  notice(): Observable<string> {
    return this.http.get(`${environment.apiUrl}/accounts/notice`, { responseType: 'text' });
  }
}
