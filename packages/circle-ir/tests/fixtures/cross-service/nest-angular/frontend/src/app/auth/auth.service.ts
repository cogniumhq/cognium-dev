import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { environment } from '../../environments/environment';

@Injectable({ providedIn: 'root' })
export class AuthService {
  constructor(private http: HttpClient) {}

  getInviteMessage(name: string): Observable<string> {
    return this.http.get(`${environment.apiUrl}/auth/invite/message`, {
      params: { name },
      responseType: 'text',
    });
  }

  getTerms(): Observable<string> {
    return this.http.get(`${environment.apiUrl}/auth/terms`, { responseType: 'text' });
  }

  getInviteCount(name: string): Observable<number> {
    return this.http.get<number>(`${environment.apiUrl}/auth/invite/count`, { params: { name } });
  }

  getBanner(): Observable<string> {
    return this.http.get(`${environment.apiUrl}/auth/banner`, { responseType: 'text' });
  }
}
