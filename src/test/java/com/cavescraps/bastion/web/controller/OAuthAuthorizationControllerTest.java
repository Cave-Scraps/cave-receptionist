package com.cavescraps.bastion.web.controller;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cavescraps.bastion.audit.api.AuditFacade;
import com.cavescraps.bastion.auth.api.AuthFacade;
import com.cavescraps.bastion.auth.api.dto.LoginCommand;
import com.cavescraps.bastion.auth.oauth2.AuthorizationCodeService;
import com.cavescraps.bastion.identity.api.dto.UserPrincipalDto;
import com.cavescraps.bastion.identity.api.enums.UserStatus;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.mock.web.MockHttpSession;

class OAuthAuthorizationControllerTest {

    private static final String CALLBACK = "https://core.freestep.app/api/customer/callback";

    private AuthFacade authFacade;
    private AuthorizationCodeService authorizationCodeService;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        authFacade = org.mockito.Mockito.mock(AuthFacade.class);
        AuditFacade auditFacade = org.mockito.Mockito.mock(AuditFacade.class);
        authorizationCodeService = org.mockito.Mockito.mock(AuthorizationCodeService.class);
        OAuthAuthorizationController controller = new OAuthAuthorizationController(
                authFacade,
                auditFacade,
                authorizationCodeService,
                Clock.fixed(Instant.parse("2026-12-13T00:00:00Z"), ZoneOffset.UTC)
        );
        mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
        when(authorizationCodeService.getTenantId("freestep-core")).thenReturn("default");
        when(authorizationCodeService.getAppId("freestep-core")).thenReturn("freestep");
    }

    @Test
    void signsInAndRedirectsWithCodeAndOriginalState() throws Exception {
        String state = "bff-state-123";
        MvcResult authorization = mockMvc.perform(get("/oauth2/authorize")
                        .param("response_type", "code")
                        .param("client_id", "freestep-core")
                        .param("redirect_uri", CALLBACK)
                        .param("state", state)
                        .param("code_challenge", "A".repeat(43))
                        .param("code_challenge_method", "S256"))
                .andExpect(status().isOk())
                .andReturn();

        Matcher csrfMatcher = Pattern.compile("name=\"csrf\" value=\"([^\"]+)\"")
                .matcher(authorization.getResponse().getContentAsString());
        assertTrue(csrfMatcher.find());
        MockHttpSession session = (MockHttpSession) authorization.getRequest().getSession(false);
        assertNotNull(session);

        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "default",
                "Customer",
                Set.of("USER"),
                UserStatus.ACTIVE
        );
        when(authFacade.authenticate(any(LoginCommand.class))).thenReturn(principal);
        when(authorizationCodeService.issueCode(
                eq("freestep-core"), eq(principal), anyString())).thenReturn("one-time-code");

        MvcResult result = mockMvc.perform(post("/oauth2/login")
                        .session(session)
                        .param("csrf", csrfMatcher.group(1))
                        .param("username", "customer@example.com")
                        .param("password", "correct-horse"))
                .andExpect(status().isFound())
                .andReturn();

        assertTrue(result.getResponse().getHeader("Location").contains("code=one-time-code"));
        assertTrue(result.getResponse().getHeader("Location").contains("state=" + state));
        assertTrue(result.getResponse().getHeader("Cache-Control").contains("no-store"));
        verify(authFacade).authenticate(any(LoginCommand.class));
        verify(authorizationCodeService).issueCode(
                eq("freestep-core"), eq(principal), anyString());
    }
}
