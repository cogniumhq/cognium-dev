/**
 * controldeck#727, controldeck#728, controldeck#729 — one Maven reader
 * (`parseMavenDependencies`).
 *
 * #727: a dependency declared only inside an XML comment is not listed. The
 * commented jakarta.xml.bind:jakarta.xml.bind-api is excluded. The active
 * javax.xml.bind:jaxb-api next to that comment stays.
 * #728: the active dependency immediately after a comment that holds a sample
 * declaration is listed. javax.validation:validation-api is 2.0.1.Final.
 * #729: `${property}` versions resolve from `<properties>` in the same POM.
 * This reader does not walk parent POMs. A property it cannot resolve keeps
 * the expression and says it is unresolved. A literal version stays literal.
 * A version is never guessed.
 */
import { describe, it, expect } from 'vitest';
import { parseMavenDependencies } from '../../src/analysis/sbom.js';

const keys = (ds: { name: string; version: string; scope: string }[]) => ds.map(d => `${d.name}@${d.version}/${d.scope}`).sort();

// The comment closes as `</dependency -->` (no real end tag), then the active
// validation-api, then the active jaxb-api.
const commentPom = `<project>
  <dependencies>
        <!-- The following dependency might be an upgrade/replacement for jaxb.xml.bind.JAXBContext,
            but it looks like it requires Java 11.
            <dependency>
            <groupId>jakarta.xml.bind</groupId>
            <artifactId>jakarta.xml.bind-api</artifactId>
            <version>4.0.0</version>
            </dependency -->
        <dependency>
            <groupId>javax.validation</groupId>
            <artifactId>validation-api</artifactId>
            <version>2.0.1.Final</version>
        </dependency>
        <dependency>
            <groupId>javax.xml.bind</groupId>
            <artifactId>jaxb-api</artifactId>
            <version>2.3.1</version>
        </dependency>
  </dependencies>
</project>`;

const propertyPom = `<project>
  <properties>
    <jackson.version>2.21.2</jackson.version>
    <eclipselink.version>2.7.15</eclipselink.version>
    <junit.version>6.0.3</junit.version>
    <fluido.version>2.1.0</fluido.version>
  </properties>
  <dependencies>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>\${jackson.version}</version></dependency>
    <dependency><groupId>org.eclipse.persistence</groupId><artifactId>org.eclipse.persistence.core</artifactId><version>\${eclipselink.version}</version></dependency>
    <dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter-api</artifactId><version>\${junit.version}</version></dependency>
    <dependency><groupId>org.apache.maven.skins</groupId><artifactId>maven-fluido-skin</artifactId><version>\${fluido.version}</version></dependency>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>2.6</version></dependency>
    <dependency><groupId>org.x</groupId><artifactId>not-in-this-pom</artifactId><version>\${not.declared}</version></dependency>
  </dependencies>
</project>`;

describe('Maven inventory comments and property versions (controldeck#727 #728 #729)', () => {
  it('#727: the commented jakarta.xml.bind-api is excluded; the active jaxb-api stays', () => {
    const ds = keys(parseMavenDependencies(commentPom));
    expect(ds.some(d => d.startsWith('jakarta.xml.bind:'))).toBe(false);
    expect(ds).toContain('javax.xml.bind:jaxb-api@2.3.1/required');
  });

  it('#728: validation-api 2.0.1.Final immediately after the sample comment is listed', () => {
    expect(keys(parseMavenDependencies(commentPom))).toEqual([
      'javax.validation:validation-api@2.0.1.Final/required',
      'javax.xml.bind:jaxb-api@2.3.1/required',
    ]);
  });

  it('#729: properties in the same POM resolve; a literal stays literal; an unknown property is the expression and unresolved', () => {
    const deps = parseMavenDependencies(propertyPom);
    const version = (name: string) => deps.find(d => d.name === name);
    expect(version('com.fasterxml.jackson.core:jackson-databind')?.version).toBe('2.21.2');
    expect(version('org.eclipse.persistence:org.eclipse.persistence.core')?.version).toBe('2.7.15');
    expect(version('org.junit.jupiter:junit-jupiter-api')?.version).toBe('6.0.3');
    expect(version('org.apache.maven.skins:maven-fluido-skin')?.version).toBe('2.1.0');
    expect(version('org.yaml:snakeyaml')?.version).toBe('2.6');
    const missing = version('org.x:not-in-this-pom');
    expect(missing?.version).toBe('${not.declared} (unresolved)');
    expect(missing?.version).toContain('${not.declared}');
    expect(missing?.version).toContain('unresolved');
    expect(missing?.purl).toBe('pkg:maven/org.x/not-in-this-pom');
    expect(version('com.fasterxml.jackson.core:jackson-databind')?.purl).toBe(
      'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.21.2',
    );
  });
});
