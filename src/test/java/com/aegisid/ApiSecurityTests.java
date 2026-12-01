package com.aegisid;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

/** End-to-end checks of the security properties the README claims. Needs Docker (Testcontainers). */
@SpringBootTest(properties = {
        "management.server.port=-1",
        "aegis.rate-limit.auth.capacity=1000",
        "aegis.rate-limit.auth.refill-per-second=1000",
        "aegis.rate-limit.ip.capacity=10000",
        "aegis.rate-limit.ip.refill-per-second=1000"})
@AutoConfigureMockMvc
@Testcontainers
class ApiSecurityTests {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Container
    @ServiceConnection(name = "redis")
    static GenericContainer<?> redis = new GenericContainer<>(DockerImageName.parse("redis:7-alpine")).withExposedPorts(6379);

    private static final String PASSWORD = "correct-horse-battery";

    @Autowired
    MockMvc mvc;

    @Autowired
    ObjectMapper json;

    @Test
    void userCanReadOwnProfile() throws Exception {
        String token = accessToken(login(newUser()));
        mvc.perform(get("/api/users/" + idOf(token)).header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    @Test
    void userCannotReadAnotherUsersProfile_IDOR() throws Exception {
        String alice = accessToken(login(newUser()));
        String bobId = idOf(accessToken(login(newUser())));
        mvc.perform(get("/api/users/" + bobId).header("Authorization", "Bearer " + alice))
                .andExpect(status().isForbidden());
    }

    @Test
    void requestWithoutTokenIsRejected() throws Exception {
        mvc.perform(get("/api/users/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void unsignedAlgNoneTokenIsRejected() throws Exception {
        String header = b64("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        String payload = b64("{\"sub\":\"" + UUID.randomUUID() + "\",\"roles\":[\"IAM_ADMIN\"],"
                + "\"iss\":\"https://aegisid.local\",\"aud\":\"aegisid-api\",\"exp\":" + (Instant.now().getEpochSecond() + 600) + "}");
        mvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + header + "." + payload + "."))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tokenSignedByAnotherKeyIsRejected() throws Exception {
        RSAKey attackerKey = new RSAKeyGenerator(2048).keyID("attacker").generate();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(UUID.randomUUID().toString())
                .issuer("https://aegisid.local")
                .audience("aegisid-api")
                .jwtID(UUID.randomUUID().toString())
                .claim("roles", List.of("IAM_ADMIN"))
                .expirationTime(Date.from(Instant.now().plusSeconds(600)))
                .build();
        SignedJWT forged = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("attacker").build(), claims);
        forged.sign(new RSASSASigner(attackerKey));

        mvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + forged.serialize()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void registerRejectsUnknownFields_massAssignment() throws Exception {
        String body = json.writeValueAsString(Map.of(
                "email", "mallory-" + UUID.randomUUID() + "@example.com",
                "password", PASSWORD,
                "displayName", "Mallory",
                "role", "IAM_ADMIN"));
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
    }

    @Test
    void registerValidatesInput() throws Exception {
        String body = json.writeValueAsString(Map.of(
                "email", "not-an-email", "password", "short", "displayName", "<script>"));
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
    }

    @Test
    void regularUserCannotUseAdminApi() throws Exception {
        String token = accessToken(login(newUser()));
        mvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void wrongPasswordGivesGenericError() throws Exception {
        String email = newUser();
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("email", email, "password", "wrong-password-123"))))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("email", "nobody@example.com", "password", "wrong-password-123"))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void accessTokenIsDeadAfterLogout() throws Exception {
        JsonNode tokens = login(newUser());
        String access = accessToken(tokens);
        mvc.perform(post("/api/auth/logout").header("Authorization", "Bearer " + access)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("refreshToken", tokens.get("refreshToken").asText()))))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/users/me").header("Authorization", "Bearer " + access))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void reusingARefreshTokenRevokesTheWholeFamily() throws Exception {
        String first = login(newUser()).get("refreshToken").asText();
        String second = refresh(first, 200).get("refreshToken").asText();

        refresh(first, 401);   // replay of a used token = theft signal
        refresh(second, 401);  // so the legitimate newer token is revoked too
    }

    // --- helpers ---

    private String newUser() throws Exception {
        String email = "user-" + UUID.randomUUID() + "@example.com";
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("email", email, "password", PASSWORD, "displayName", "Test User"))))
                .andExpect(status().isAccepted());
        return email;
    }

    private JsonNode login(String email) throws Exception {
        String body = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("email", email, "password", PASSWORD))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }

    private JsonNode refresh(String refreshToken, int expectedStatus) throws Exception {
        String body = mvc.perform(post("/api/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("refreshToken", refreshToken))))
                .andExpect(status().is(expectedStatus))
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }

    private static String accessToken(JsonNode tokens) {
        return tokens.get("accessToken").asText();
    }

    private String idOf(String accessToken) throws Exception {
        String body = mvc.perform(get("/api/users/me").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body).get("id").asText();
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }
}
