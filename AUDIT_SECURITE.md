# Audit de Sécurité — beaver-backend
**Projet :** fusion_forge / beaver-backend  
**Technologie :** Java 21, Spring Boot 3.3.5, MongoDB, JWT  
**Date :** Mars 2026  
**Auditeur :** GitHub Copilot  
**Référentiel :** OWASP Top 10 (2021)

---

## Résumé exécutif

L'analyse du projet révèle **plusieurs vulnérabilités critiques et majeures**, couvrant 6 des 10 catégories OWASP. Les risques les plus graves sont un contrôle d'accès absent sur la quasi-totalité des endpoints utilisateur, des secrets d'authentification hardcodés dans le code source, et une exposition des données de tous les utilisateurs sans restriction.

| Criticité | Nombre |
|-----------|--------|
| 🔴 Critique | 3 |
| 🟠 Majeur | 6 |
| 🟡 Mineur | 4 |

---

## A01 — Broken Access Control (Contrôle d'accès cassé)

### 🔴 [CRITIQUE] IDOR sur PATCH /api/users/{id}

**Fichier :** `controllers/UserController.java`  
**Lignes concernées :** `patchById()`

```java
@PatchMapping("/{id}")
public ResponseEntity<String> patchById(@PathVariable String id, @RequestBody UserPatchDto userPatchDto) {
    // Aucune vérification que l'utilisateur connecté == id cible
    userService.patchUserById(id, userPatchDto);
    return ResponseEntity.ok("Utilisateur mis à jour");
}
```

**Problème :** N'importe quel utilisateur authentifié peut modifier le profil de n'importe quel autre utilisateur (firstname, lastname, email, téléphone, mot de passe) en changeant simplement l'`{id}` dans l'URL.  
**Impact :** Prise de contrôle de compte, modification de données personnelles d'autres utilisateurs.

**Correction :**
```java
@PatchMapping("/{id}")
public ResponseEntity<String> patchById(@PathVariable String id,
                                         @RequestBody UserPatchDto userPatchDto,
                                         Authentication authentication) {
    User currentUser = (User) authentication.getPrincipal();
    if (!currentUser.getId().equals(id)) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Accès interdit");
    }
    userService.patchUserById(id, userPatchDto);
    return ResponseEntity.ok("Utilisateur mis à jour");
}
```

---

### 🔴 [CRITIQUE] IDOR sur DELETE /api/users/{id} + endpoint fonctionnellement cassé

**Fichier :** `controllers/UserController.java`

```java
@DeleteMapping("/{id}")
public void remove(@PathVariable String id, User userToDelete) {
    userRepository.delete(userToDelete); // userToDelete est vide (pas de @RequestBody)
}
```

**Problèmes :**
1. `User userToDelete` sans `@RequestBody` → Spring crée un objet `User` vide → supprime un utilisateur null ou lance une erreur silencieuse.
2. Le `{id}` du path est **ignoré**, aucune vérification de l'identité.
3. Aucun contrôle admin/propriétaire.

**Correction :**
```java
@DeleteMapping("/{id}")
public ResponseEntity<Void> remove(@PathVariable String id, Authentication authentication) {
    User currentUser = (User) authentication.getPrincipal();
    if (!currentUser.getId().equals(id)) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
    }
    userRepository.deleteById(id);
    return ResponseEntity.noContent().build();
}
```

---

### 🟠 [MAJEUR] GET /api/users expose TOUS les utilisateurs à n'importe quel user authentifié

**Fichier :** `controllers/UserController.java`

```java
@GetMapping
public ResponseEntity<List<User>> allUsers() {
    List<User> users = userService.getAllUsers();
    return ResponseEntity.ok(users); // retourne TOUS les utilisateurs
}
```

**Problème :** Toute personne connectée peut récupérer la liste complète de tous les comptes (noms, prénoms, email, téléphone, date de naissance…). Pas de restriction admin, pas de pagination.  
**Impact :** Fuite massive de données personnelles (RGPD), attaque par énumération.

**Correction :** Restreindre aux admins avec `@PreAuthorize("hasRole('ADMIN')")` ou supprimer l'endpoint si inutile métier.

---

### 🟠 [MAJEUR] POST /api/recommendations — user non vérifié

**Fichier :** `controllers/RecommendationController.java`

```java
@PostMapping
public ResponseEntity<Recommendation> postRecommendation(@RequestBody Recommendation recommendation) {
    // recommendation.getUser() vient directement du body → n'importe quel userId peut être injecté
    Recommendation savedRecommendation = recommendationRepository.save(recommendation);
    ...
}
```

**Problème :** Le champ `user` de la recommandation est pris du corps de la requête sans vérification. Un utilisateur peut poster une recommandation au nom de quelqu'un d'autre.

**Correction :** Ignorer le champ `user` du body et l'injecter depuis le contexte d'authentification :
```java
@PostMapping
public ResponseEntity<Recommendation> postRecommendation(@RequestBody Recommendation recommendation,
                                                           Authentication authentication) {
    User currentUser = (User) authentication.getPrincipal();
    recommendation.setUser(currentUser);
    ...
}
```

---

## A02 — Cryptographic Failures (Défaillances cryptographiques)

### 🔴 [CRITIQUE] Secrets hardcodés dans application.properties

**Fichier :** `src/main/resources/application.properties`

```properties
spring.data.mongodb.uri=mongodb://root:passecure@localhost:27017
security.jwt.secret-key=3cfa76ef14937c1c0ea519f8fc057a80fcd04a7420f8e8bcd0a7567c272e007b
```

**Problèmes :**
1. Le mot de passe MongoDB `passecure` est en clair dans un fichier probablement versionné (Git).
2. La clé secrète JWT est exposée → n'importe qui ayant accès au repo peut forger des tokens JWT valides.
3. Ce fichier est présent dans le repository sans `.gitignore`.

**Correction :**
```properties
# application.properties (versionné)
spring.data.mongodb.uri=${MONGODB_URI}
security.jwt.secret-key=${JWT_SECRET_KEY}
security.jwt.expiration-time=${JWT_EXPIRATION_TIME:3600000}
```
Utiliser des variables d'environnement ou un fichier `.env` non versionné (ajouté au `.gitignore`).

---

### 🟡 [MINEUR] Algorithme JWT HS256 — clé trop courte

**Fichier :** `services/JwtService.java`

```java
.signWith(getSignInKey(), SignatureAlgorithm.HS256)
```

HS256 est acceptable mais la clé utilisée (32 octets) est au minimum requis. Préférer RS256 (asymétrique) en production pour permettre la rotation de clé et la vérification sans exposer la clé privée.

---

## A05 — Security Misconfiguration (Mauvaise configuration de sécurité)

### 🟠 [MAJEUR] CORS ouvert à toutes les origines

**Fichier :** `configs/SecurityConfig.java`

```java
configuration.setAllowedOrigins(List.of("*")); // TOUTES les origines autorisées
```

**Problème :** L'API accepte des requêtes cross-origin de n'importe quel domaine. Combiné aux tokens JWT, cela expose l'API à des attaques depuis des sites malveillants.

**Correction :**
```java
configuration.setAllowedOrigins(List.of("https://mon-frontend.com", "https://app.example.com"));
```

---

### 🟡 [MINEUR] Logging de sécurité en TRACE en production

**Fichier :** `application.properties`

```properties
logging.level.org.springframework.security.web=TRACE
```

**Problème :** Le niveau TRACE enregistre les détails de chaque requête et décision d'autorisation, y compris les tokens partiels. Ces logs peuvent être exfiltrés ou exposer des informations sensibles.

**Correction :** Passer à `WARN` ou `ERROR` en production, utiliser des profils Spring :
```properties
# application-prod.properties
logging.level.org.springframework.security.web=WARN
```

---

### 🟡 [MINEUR] spring-boot-devtools dans les dépendances

**Fichier :** `pom.xml`

```xml
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-devtools</artifactId>
    <scope>runtime</scope>
    <optional>true</optional>
</dependency>
```

**Problème :** `devtools` active le rechargement à chaud et expose des endpoints de diagnostic. Même marqué `optional`, il ne doit pas être déployé en production.

---

## A07 — Identification and Authentication Failures

### 🟠 [MAJEUR] Énumération d'emails via endpoint public

**Fichier :** `controllers/AuthenticationController.java`

```java
@PostMapping("/check-email")
public ResponseEntity<Map<String, Boolean>> checkEmail(@RequestBody Map<String, String> requestBody) {
    String email = requestBody.get("mail");
    boolean isEmailTaken = authService.isEmailAlreadyRegistered(email);
    response.put("exists", isEmailTaken); // Révèle si un email existe
}
```

**Problème :** Cet endpoint est public (sous `/api/auth/**`), sans rate limiting. Il permet d'énumérer tous les comptes enregistrés en testant des emails. Un attaquant peut scanner des milliers d'emails et savoir qui a un compte.  
**Impact :** Violation de confidentialité, facilite les attaques ciblées (phishing, credential stuffing).

**Correction :** 
- Retourner toujours `200 OK` sans révéler si l'email existe (réserver l'info à l'étape d'inscription).
- Si nécessaire, protéger avec rate limiting (ex: 5 req/min par IP).

---

### 🟠 [MAJEUR] Changement de mot de passe sans vérification de l'ancien

**Fichier :** `services/UserService.java`, `controllers/UserController.java`

```java
if (userPatchDTO.getNewPassword() != null) {
    String hashedPassword = bCryptPasswordEncoder.encode(userPatchDTO.getNewPassword());
    userToPatch.setPassword(hashedPassword);
}
```

**Problème :** Un attaquant qui vole un token JWT peut immédiatement changer le mot de passe sans connaître l'ancien. De plus, le nouveau mot de passe n'est pas validé (regex de force) dans le service PATCH.

**Correction :**
1. Exiger le mot de passe actuel dans le `UserPatchDto`.
2. Appliquer la même `PASSWORD_REGEX` que lors de l'inscription.
3. Invalider les autres sessions actives après changement de mot de passe.

---

### 🟡 [MINEUR] Absence de mécanisme de révocation des tokens JWT

**Fichier :** `services/JwtService.java`

Les JWT sont stateless et expirent après 1h. Il n'existe pas de liste noire (blacklist) ni de refresh token. En cas de déconnexion, vol de token, ou changement de mot de passe, le token reste valide jusqu'à son expiration.

**Correction :** Implémenter une blacklist en Redis ou maintenir une table de sessions en base.

---

## A09 — Security Logging and Monitoring Failures

### 🟡 [MINEUR] Absence de logs d'audit sur les opérations sensibles

Le projet ne journalise pas :
- Les créations/suppressions de compte
- Les tentatives de connexion échouées
- Les modifications de données sensibles (mot de passe, email)
- Les accès aux endpoints d'administration

**Correction :** Ajouter un service d'audit utilisant SLF4J avec des events structurés pour toutes les opérations sensibles.

---

## Récapitulatif par fichier

| Fichier | Vulnérabilités |
|---------|---------------|
| `application.properties` | 🔴 Secrets en clair, 🟡 TRACE logging |
| `SecurityConfig.java` | 🟠 CORS wildcard |
| `UserController.java` | 🔴 IDOR PATCH, 🔴 DELETE cassé, 🟠 listing tous les users |
| `AuthenticationController.java` | 🟠 Énumération d'emails, 🟠 LoginResponse expose toutes les données |
| `RecommendationController.java` | 🟠 User non vérifié sur POST |
| `JwtService.java` | 🟡 Pas de révocation |
| `UserService.java` | 🟠 Changement password sans vérif |
| `pom.xml` | 🟡 devtools |

---

## Correspondance OWASP Top 10

| # | Catégorie OWASP | Statut |
|---|-----------------|--------|
| A01 | Broken Access Control | ❌ Vulnérable |
| A02 | Cryptographic Failures | ❌ Vulnérable |
| A03 | Injection | ✅ Correct (Spring Data MongoDB protège les @Query) |
| A04 | Insecure Design | ⚠️ Partiel (pas de logs d'audit, pas de révocation JWT) |
| A05 | Security Misconfiguration | ❌ Vulnérable |
| A06 | Vulnerable Components | ⚠️ JJWT 0.11.5 — vérifier CVEs |
| A07 | Auth Failures | ❌ Vulnérable |
| A08 | Integrity Failures | ✅ BCrypt utilisé correctement |
| A09 | Logging & Monitoring | ❌ Insuffisant |
| A10 | SSRF | ✅ Non applicable ici |

---

## Priorité de correction

1. **Immédiat** : Sortir les secrets de `application.properties` (JWT key + MongoDB password)
2. **Immédiat** : Corriger les IDOR sur PATCH et DELETE `/api/users/{id}`
3. **Court terme** : Restreindre `GET /api/users` aux admins
4. **Court terme** : Fixer le CORS et l'énumération d'emails
5. **Moyen terme** : Ajouter validation du mot de passe actuel lors du changement
6. **Moyen terme** : Mettre en place de l'audit logging
