import { describe, it, expect } from 'vitest';
import {
  goDeclarationsOf, goInterfaceMethods, goMethodReceiver, goNamedType, goPackageVars, goResultType,
} from '../../src/resolution/go-receivers.js';

describe('Go receiver typing helpers', () => {
  it('goNamedType: named types through pointers and type arguments', () => {
    expect(goNamedType('*Ledger')).toEqual({ name: 'Ledger' });
    expect(goNamedType('store.Store')).toEqual({ qualifier: 'store', name: 'Store' });
    expect(goNamedType('*Set[T]')).toEqual({ name: 'Set' });
    for (const t of ['string', 'error', '[]Ledger', 'map[string]Ledger', 'chan int', 'func()', '', null]) {
      expect(goNamedType(t), String(t)).toBeUndefined();
    }
  });

  it('goMethodReceiver: the receiver name and type of a method declaration', () => {
    expect(goMethodReceiver('func (s *Service) Save(v string) {')).toEqual({ name: 's', type: '*Service' });
    expect(goMethodReceiver('func (s *Set[T]) Add(v T) {')).toEqual({ name: 's', type: '*Set[T]' });
    expect(goMethodReceiver('func (Service) Name() string {')).toBeUndefined();
    expect(goMethodReceiver('func run(j *Task) {')).toBeUndefined();
  });

  it('goDeclarationsOf: the declaration shapes of a local', () => {
    expect(goDeclarationsOf('\ta := &Ledger{}', 'a')).toEqual([{ kind: 'type', text: 'Ledger' }]);
    expect(goDeclarationsOf('\ta := &Ledger{', 'a')).toEqual([{ kind: 'type', text: 'Ledger' }]);
    expect(goDeclarationsOf('\ta := store.Ledger{Name: "x"}', 'a')).toEqual([{ kind: 'type', text: 'store.Ledger' }]);
    expect(goDeclarationsOf('\tvar a *Ledger', 'a')).toEqual([{ kind: 'type', text: '*Ledger' }]);
    expect(goDeclarationsOf('\tvar a = new(Ledger)', 'a')).toEqual([{ kind: 'type', text: 'Ledger' }]);
    expect(goDeclarationsOf('\ta, err := NewLedger(cfg)', 'a')).toEqual([{ kind: 'call', callee: 'NewLedger', index: 0 }]);
    expect(goDeclarationsOf('\tdb, a := open(), ledger.New()', 'a')).toEqual([{ kind: 'call', callee: 'ledger.New', index: 0 }]);
    expect(goDeclarationsOf('\tif a := s.ledger; a != nil {', 'a')).toEqual([{ kind: 'value', path: 's.ledger' }]);
    expect(goDeclarationsOf('\tfor _, a := range all {', 'a')).toEqual([{ kind: 'unknown' }]);
    expect(goDeclarationsOf('\ta := s.pick()', 'a')).toEqual([{ kind: 'call', callee: 's.pick', index: 0 }]);
    // Not declarations: an assignment, another name, a name in a string or a comment.
    expect(goDeclarationsOf('\ta = &Task{}', 'a')).toEqual([]);
    expect(goDeclarationsOf('\tab := &Task{}', 'a')).toEqual([]);
    expect(goDeclarationsOf('\tlog.Print("a := &Task{}") // a := &Task{}', 'a')).toEqual([]);
  });

  it('goPackageVars: single declarations and var blocks', () => {
    const vars = goPackageVars([
      'package svc',
      '',
      'var store = &Store{}',
      'var (',
      '\tdb *DB',
      '\tcache, index Cache',
      ')',
      'func f() {',
      '\tvar local Task',
      '}',
    ]);
    expect(vars.get('store')).toEqual([{ kind: 'type', text: 'Store' }]);
    expect(vars.get('db')).toEqual([{ kind: 'type', text: '*DB' }]);
    expect(vars.get('index')).toEqual([{ kind: 'type', text: 'Cache' }]);
    expect(vars.has('local')).toBe(false);
  });

  it('goResultType: a result of a result list', () => {
    expect(goResultType('*Task', 0)).toBe('*Task');
    expect(goResultType('(*Task, error)', 0)).toBe('*Task');
    expect(goResultType('(*Task, error)', 1)).toBe('error');
    expect(goResultType('(j *Task, err error)', 0)).toBe('*Task');
    expect(goResultType('store.Store', 0)).toBe('store.Store');
    expect(goResultType('*Task', 1)).toBeUndefined();
  });

  it('goInterfaceMethods: listed methods and embedded interfaces', () => {
    const lines = ['type Store interface {', '\tSave(v string) error', '\tio.Closer', '\tFind(id int) (*Item, error)', '}'];
    expect(goInterfaceMethods(lines, 1, 5)).toEqual({ methods: ['Save', 'Find'], embedded: true });
    expect(goInterfaceMethods(['type R interface { Put(v string) }'], 1, 1)).toEqual({ methods: ['Put'], embedded: false });
  });
});
