import { describe, expect, it } from 'vitest';
import {
  parseMavenModel,
  resolveMavenProperties,
  interpolateMavenValue,
  resolveMavenModelOffline,
  parseMavenDependencies,
} from '../../src/index.js';

describe('parseMavenModel', () => {
  it('parses a single POM with coords, scopes, optional, type, classifier, and exclusions', () => {
    const pom = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<project xmlns="http://maven.apache.org/POM/4.0.0">',
      '  <modelVersion>4.0.0</modelVersion>',
      '  <groupId>com.example</groupId>',
      '  <artifactId>demo-app</artifactId>',
      '  <version>1.2.3</version>',
      '  <packaging>war</packaging>',
      '  <properties>',
      '    <slf4j.version>2.0.16</slf4j.version>',
      '    <changelist/>',
      '  </properties>',
      '  <dependencies>',
      '    <dependency>',
      '      <groupId>org.slf4j</groupId>',
      '      <artifactId>slf4j-api</artifactId>',
      '      <version>${slf4j.version}</version>',
      '    </dependency>',
      '    <dependency>',
      '      <groupId>jakarta.servlet</groupId>',
      '      <artifactId>jakarta.servlet-api</artifactId>',
      '      <version>6.0.0</version>',
      '      <scope>provided</scope>',
      '    </dependency>',
      '    <dependency>',
      '      <groupId>com.fasterxml.jackson.core</groupId>',
      '      <artifactId>jackson-databind</artifactId>',
      '      <version>2.18.0</version>',
      '      <optional>true</optional>',
      '      <classifier>shaded</classifier>',
      '      <type>jar</type>',
      '      <exclusions>',
      '        <exclusion>',
      '          <groupId>com.fasterxml.jackson.core</groupId>',
      '          <artifactId>jackson-annotations</artifactId>',
      '        </exclusion>',
      '        <exclusion>',
      '          <groupId>*</groupId>',
      '          <artifactId>*</artifactId>',
      '        </exclusion>',
      '      </exclusions>',
      '    </dependency>',
      '    <dependency>',
      '      <groupId>org.junit.jupiter</groupId>',
      '      <artifactId>junit-jupiter</artifactId>',
      '      <version>5.11.0</version>',
      '      <scope>test</scope>',
      '    </dependency>',
      '  </dependencies>',
      '</project>',
    ].join('\n');

    const model = parseMavenModel(pom);
    expect(model.coords).toEqual({
      groupId: 'com.example',
      artifactId: 'demo-app',
      version: '1.2.3',
      packaging: 'war',
    });
    expect(model.parent).toBeNull();
    expect(model.properties.get('slf4j.version')).toBe('2.0.16');
    expect(model.properties.get('changelist')).toBe('');
    expect(model.dependencies).toHaveLength(4);
    expect(model.dependencies[0]).toMatchObject({
      groupId: 'org.slf4j',
      artifactId: 'slf4j-api',
      version: '${slf4j.version}',
      scope: null,
      optional: false,
      exclusions: [],
    });
    expect(model.dependencies[1].scope).toBe('provided');
    expect(model.dependencies[2]).toMatchObject({
      optional: true,
      classifier: 'shaded',
      type: 'jar',
      exclusions: [
        { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-annotations' },
        { groupId: '*', artifactId: '*' },
      ],
    });
    expect(model.dependencies[3].scope).toBe('test');
  });

  it('separates project dependencies from dependencyManagement pins, BOM imports, pluginDependencies, and profiles', () => {
    const pom = [
      '<project>',
      '  <groupId>com.example</groupId>',
      '  <artifactId>web-app</artifactId>',
      '  <version>2.0.0</version>',
      '  <dependencyManagement>',
      '    <dependencies>',
      '      <dependency>',
      '        <groupId>com.fasterxml.jackson</groupId>',
      '        <artifactId>jackson-bom</artifactId>',
      '        <version>2.18.2</version>',
      '        <type>pom</type>',
      '        <scope>import</scope>',
      '      </dependency>',
      '      <dependency>',
      '        <groupId>org.yaml</groupId>',
      '        <artifactId>snakeyaml</artifactId>',
      '        <version>2.3</version>',
      '      </dependency>',
      '    </dependencies>',
      '  </dependencyManagement>',
      '  <dependencies>',
      '    <dependency>',
      '      <groupId>org.yaml</groupId>',
      '      <artifactId>snakeyaml</artifactId>',
      '    </dependency>',
      '  </dependencies>',
      '  <build>',
      '    <pluginManagement>',
      '      <plugins>',
      '        <plugin>',
      '          <groupId>org.apache.maven.plugins</groupId>',
      '          <artifactId>maven-compiler-plugin</artifactId>',
      '          <dependencies>',
      '            <dependency>',
      '              <groupId>org.codehaus.plexus</groupId>',
      '              <artifactId>plexus-compiler-javac</artifactId>',
      '              <version>2.15.0</version>',
      '            </dependency>',
      '          </dependencies>',
        '        </plugin>',
      '      </plugins>',
      '    </pluginManagement>',
      '    <plugins>',
      '      <plugin>',
      '        <groupId>org.flywaydb</groupId>',
      '        <artifactId>flyway-maven-plugin</artifactId>',
      '        <dependencies>',
      '          <dependency>',
      '            <groupId>org.postgresql</groupId>',
      '            <artifactId>postgresql</artifactId>',
      '            <version>42.7.4</version>',
      '          </dependency>',
      '        </dependencies>',
      '      </plugin>',
      '    </plugins>',
      '  </build>',
      '  <profiles>',
      '    <profile>',
      '      <id>dev</id>',
      '      <activation><activeByDefault>true</activeByDefault></activation>',
      '      <properties><profile.prop>enabled</profile.prop></properties>',
      '      <dependencies>',
      '        <dependency><groupId>com.h2database</groupId><artifactId>h2</artifactId><version>2.3.232</version></dependency>',
      '      </dependencies>',
      '    </profile>',
      '    <profile>',
      '      <id>mysql</id>',
      '      <dependencies>',
      '        <dependency><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>9.1.0</version></dependency>',
      '      </dependencies>',
      '    </profile>',
      '  </profiles>',
      '</project>',
    ].join('\n');

    const model = parseMavenModel(pom);
    expect(model.dependencies.map((d) => d.artifactId)).toEqual(['snakeyaml']);
    expect(model.dependencyManagement.dependencies.map((d) => d.artifactId)).toEqual(['snakeyaml']);
    expect(model.dependencyManagement.imports).toHaveLength(1);
    expect(model.dependencyManagement.imports[0]).toMatchObject({
      groupId: 'com.fasterxml.jackson',
      artifactId: 'jackson-bom',
      version: '2.18.2',
      type: 'pom',
      scope: 'import',
    });
    expect(model.pluginDependencies.map((d) => d.artifactId)).toEqual([
      'plexus-compiler-javac',
      'postgresql',
    ]);
    expect(model.profiles).toHaveLength(2);
    expect(model.profiles[0]).toMatchObject({ id: 'dev', activeByDefault: true });
    expect(model.profiles[0].properties.get('profile.prop')).toBe('enabled');
    expect(model.profiles[1]).toMatchObject({ id: 'mysql', activeByDefault: false });
  });

  it('handles parent relativePath forms and inherits groupId/version when omitted', () => {
    const defaultRel = parseMavenModel('<project><parent><groupId>com.example</groupId><artifactId>root-parent</artifactId><version>3.0.0</version></parent><artifactId>child-a</artifactId></project>');
    expect(defaultRel.parent).toEqual({
      groupId: 'com.example',
      artifactId: 'root-parent',
      version: '3.0.0',
      relativePath: '../pom.xml',
    });
    expect(defaultRel.coords).toEqual({
      groupId: 'com.example',
      artifactId: 'child-a',
      version: '3.0.0',
      packaging: null,
    });

    const emptySelfClosing = parseMavenModel('<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.4.0</version><relativePath/></parent><artifactId>svc</artifactId></project>');
    expect(emptySelfClosing.parent?.relativePath).toBeNull();

    const emptyTag = parseMavenModel('<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.4.0</version><relativePath>  </relativePath></parent><artifactId>svc</artifactId></project>');
    expect(emptyTag.parent?.relativePath).toBeNull();

    const customRel = parseMavenModel('<project><parent><groupId>com.example</groupId><artifactId>corp-parent</artifactId><version>1.0.0</version><relativePath>../parent/pom.xml</relativePath></parent><artifactId>svc</artifactId></project>');
    expect(customRel.parent?.relativePath).toBe('../parent/pom.xml');
  });

  it('strips XML comments, preserves CDATA, reports unterminated comments, and handles malformed XML gracefully', () => {
    const warnings: string[] = [];
    const pom = [
      '<project>',
      '  <groupId>com.example</groupId>',
      '  <artifactId>safe</artifactId>',
      '  <version>1.0.0</version>',
      '  <!-- <dependencies><dependency><groupId>ghost</groupId><artifactId>ghost</artifactId><version>1.0</version></dependency> -->',
      '  <dependencies>',
      '    <dependency>',
      '      <groupId>org.real</groupId>',
      '      <artifactId>real-lib</artifactId>',
      '      <version><![CDATA[1.2.3]]></version>',
      '    </dependency>',
      '  </dependencies>',
      '  <!-- unterminated comment',
    ].join('\n');

    const model = parseMavenModel(pom, (msg) => warnings.push(msg));
    expect(model.dependencies.map((d) => d.groupId + ':' + d.artifactId + ':' + d.version)).toEqual([
      'org.real:real-lib:1.2.3',
    ]);
    expect(warnings.length).toBeGreaterThan(0);
    expect(parseMavenModel('')).toMatchObject({
      coords: { groupId: null, artifactId: null, version: null, packaging: null },
      dependencies: [],
    });
    expect(() => parseMavenModel('<project><dependencies><dependency><groupId>a')).not.toThrow();
  });
});

describe('resolveMavenProperties and interpolateMavenValue', () => {
  it('resolves chained properties, CI-friendly revision/changelist, and guards cycles and length', () => {
    const raw = new Map<string, string>([
      ['major', '2'],
      ['minor', '18'],
      ['patch', '1'],
      ['jackson.version', '${major}.${minor}.${patch}'],
      ['jackson.databind.version', '${jackson.version}'],
      ['revision', '4.2.0'],
      ['changelist', ''],
      ['project.version', '${revision}${changelist}'],
      ['cycA', '${cycB}'],
      ['cycB', '${cycA}'],
      ['missingRef', '${does.not.exist}'],
      ['big0', '0123456789abcdef0123456789abcdef'],
      ['big1', '${big0}${big0}${big0}${big0}'],
      ['big2', '${big1}${big1}${big1}'],
    ]);

    const resolved = resolveMavenProperties(raw);
    expect(resolved.get('jackson.version')).toBe('2.18.1');
    expect(resolved.get('jackson.databind.version')).toBe('2.18.1');
    expect(resolved.get('project.version')).toBe('4.2.0');
    expect(resolved.has('cycA')).toBe(false);
    expect(resolved.has('cycB')).toBe(false);
    expect(resolved.has('missingRef')).toBe(false);
    expect(resolved.has('big2')).toBe(false);

    expect(interpolateMavenValue('${jackson.databind.version}', resolved)).toEqual({
      value: '2.18.1',
      resolved: true,
    });
    expect(interpolateMavenValue('v${missingRef}', resolved)).toEqual({
      value: 'v${missingRef}',
      resolved: false,
    });
  });
});

describe('resolveMavenModelOffline', () => {
  it('resolves a multi-module reactor across grandparent -> parent -> child with property and management precedence', () => {
    const rootPom = [
      '<project>',
      '  <groupId>com.acme</groupId>',
      '  <artifactId>acme-reactor</artifactId>',
      '  <version>${revision}</version>',
      '  <packaging>pom</packaging>',
      '  <modules><module>parent</module><module>services/api</module></modules>',
      '  <properties>',
      '    <revision>5.1.0</revision>',
      '    <guava.version>32.0.0-jre</guava.version>',
      '    <snakeyaml.version>2.7</snakeyaml.version>',
      '  </properties>',
      '  <dependencyManagement><dependencies>',
      '    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>${guava.version}</version></dependency>',
      '    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>${snakeyaml.version}</version><scope>runtime</scope></dependency>',
      '  </dependencies></dependencyManagement>',
      '</project>',
    ].join('\n');

    const midParentPom = [
      '<project>',
      '  <parent><groupId>com.acme</groupId><artifactId>acme-reactor</artifactId><version>${revision}</version><relativePath>../pom.xml</relativePath></parent>',
      '  <artifactId>acme-parent</artifactId>',
      '  <packaging>pom</packaging>',
      '  <properties><guava.version>33.3.1-jre</guava.version></properties>',
      '</project>',
    ].join('\n');

    const childPom = [
      '<project>',
      '  <parent><groupId>com.acme</groupId><artifactId>acme-parent</artifactId><version>${revision}</version><relativePath>../../parent</relativePath></parent>',
      '  <artifactId>acme-api</artifactId>',
      '  <dependencyManagement><dependencies>',
      '    <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.16</version></dependency>',
      '  </dependencies></dependencyManagement>',
      '  <dependencies>',
      '    <dependency><groupId>${project.groupId}</groupId><artifactId>acme-core</artifactId><version>${project.version}</version></dependency>',
      '    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId></dependency>',
      '    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId></dependency>',
      '    <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId></dependency>',
      '    <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.17.0</version></dependency>',
      '  </dependencies>',
      '</project>',
    ].join('\n');

    const poms = new Map<string, string>([
      ['pom.xml', rootPom],
      ['parent/pom.xml', midParentPom],
      ['services/api/pom.xml', childPom],
    ]);

    const rootResolved = resolveMavenModelOffline('pom.xml', poms);
    expect(rootResolved.modules).toEqual(['parent', 'services/api']);
    expect(rootResolved.coords.version).toBe('5.1.0');

    const childResolved = resolveMavenModelOffline('services/api/pom.xml', poms);
    expect(childResolved.parentChain).toEqual(['services/api/pom.xml', 'parent/pom.xml', 'pom.xml']);
    expect(childResolved.unresolvedParent).toBeNull();
    expect(childResolved.coords).toEqual({
      groupId: 'com.acme',
      artifactId: 'acme-api',
      version: '5.1.0',
      packaging: null,
    });

    const byArt = new Map(childResolved.dependencies.map((d) => [d.artifactId, d]));
    expect(byArt.get('acme-core')).toMatchObject({
      groupId: 'com.acme',
      resolvedVersion: '5.1.0',
      versionSource: 'property',
      unresolvedReason: null,
    });
    expect(byArt.get('guava')).toMatchObject({
      resolvedVersion: '33.3.1-jre',
      versionSource: 'parent',
      unresolvedReason: null,
    });
    expect(byArt.get('snakeyaml')).toMatchObject({
      resolvedVersion: '2.7',
      versionSource: 'parent',
      scope: 'runtime',
    });
    expect(byArt.get('slf4j-api')).toMatchObject({
      resolvedVersion: '2.0.16',
      versionSource: 'dependencyManagement',
    });
    expect(byArt.get('commons-io')).toMatchObject({
      resolvedVersion: '2.17.0',
      versionSource: 'manifest',
    });
  });

  it('reports unresolvedReason accurately for external parents, offline BOM imports, and undefined properties without dropping deps', () => {
    const pom = [
      '<project>',
      '  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.4.0</version><relativePath/></parent>',
      '  <groupId>com.example</groupId>',
      '  <artifactId>boot-svc</artifactId>',
      '  <version>1.0.0</version>',
      '  <properties><local.version>1.5.0</local.version></properties>',
      '  <dependencyManagement><dependencies>',
      '    <dependency><groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId><version>${jackson.bom.version}</version><type>pom</type><scope>import</scope></dependency>',
      '    <dependency><groupId>org.example</groupId><artifactId>local-managed</artifactId><version>${local.version}</version></dependency>',
      '  </dependencies></dependencyManagement>',
      '  <dependencies>',
      '    <dependency><groupId>org.example</groupId><artifactId>local-managed</artifactId></dependency>',
      '    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>',
      '    <dependency><groupId>org.example</groupId><artifactId>missing-prop</artifactId><version>${undefined.version}</version></dependency>',
      '  </dependencies>',
      '</project>',
    ].join('\n');

    const resolved = resolveMavenModelOffline('pom.xml', new Map([['pom.xml', pom]]));
    expect(resolved.unresolvedParent).toMatchObject({
      groupId: 'org.springframework.boot',
      artifactId: 'spring-boot-starter-parent',
      version: '3.4.0',
      relativePath: null,
    });
    expect(resolved.bomImports).toHaveLength(1);
    expect(resolved.dependencies).toHaveLength(3);

    const byArt = new Map(resolved.dependencies.map((d) => [d.artifactId, d]));
    expect(byArt.get('local-managed')).toMatchObject({
      resolvedVersion: '1.5.0',
      versionSource: 'dependencyManagement',
      unresolvedReason: null,
    });
    expect(byArt.get('jackson-databind')).toMatchObject({
      resolvedVersion: null,
      versionSource: null,
      unresolvedReason: 'import-bom-offline',
    });
    expect(byArt.get('missing-prop')).toMatchObject({
      resolvedVersion: null,
      versionSource: null,
      unresolvedReason: 'unresolved-property',
    });
  });

  it('guards against cyclic relativePath and mismatched parent artifactId, and supports opt-in activeByDefault profiles', () => {
    const pomA = [
      '<project>',
      '  <parent><groupId>com.acme</groupId><artifactId>b</artifactId><version>1.0</version><relativePath>b/pom.xml</relativePath></parent>',
      '  <artifactId>a</artifactId>',
      '  <profiles><profile>',
      '    <id>default-prof</id>',
      '    <activation><activeByDefault>true</activeByDefault></activation>',
      '    <dependencies><dependency><groupId>com.h2database</groupId><artifactId>h2</artifactId><version>2.3.232</version></dependency></dependencies>',
      '  </profile></profiles>',
      '</project>',
    ].join('\n');
    const pomB = [
      '<project>',
      '  <parent><groupId>com.acme</groupId><artifactId>a</artifactId><version>1.0</version><relativePath>../pom.xml</relativePath></parent>',
      '  <artifactId>b</artifactId>',
      '</project>',
    ].join('\n');

    const poms = new Map([['pom.xml', pomA], ['b/pom.xml', pomB]]);
    const withoutProfiles = resolveMavenModelOffline('pom.xml', poms);
    expect(withoutProfiles.parentChain).toEqual(['pom.xml', 'b/pom.xml']);
    expect(withoutProfiles.unresolvedParent?.artifactId).toBe('a');
    expect(withoutProfiles.dependencies).toHaveLength(0);

    const withProfiles = resolveMavenModelOffline('pom.xml', poms, {
      includeActiveByDefaultProfiles: true,
    });
    expect(withProfiles.dependencies.map((d) => d.artifactId)).toEqual(['h2']);

    // Existing parseMavenDependencies export stays backward-compatible.
    expect(parseMavenDependencies(pomA).map((d) => d.name)).toEqual(['com.h2database:h2']);
  });
});
