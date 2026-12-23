package bolascanner.app;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

/** Pins down the planted behaviour so the scanner always has a known target. */
@SpringBootTest
@AutoConfigureMockMvc
class InvoiceControllerTest {

    private static final String BODY = "{\"amount\": 42.50, \"description\": \"alice's invoice\"}";

    @Autowired
    MockMvc mvc;

    private long createAsAlice() throws Exception {
        String body = mvc.perform(post("/invoices")
                        .with(httpBasic("alice", "alice-password"))
                        .contentType(MediaType.APPLICATION_JSON)
                        // "owner" is ignored: the server takes it from the login.
                        .content("{\"amount\": 42.50, \"description\": \"alice's invoice\", \"owner\": \"bob\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.owner").value("alice"))
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }

    @Test
    void plantedFlaw_bobCanReadAlicesInvoice() throws Exception {
        long id = createAsAlice();
        mvc.perform(get("/invoices/{id}", id).with(httpBasic("bob", "bob-password")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.owner").value("alice"));
    }

    @Test
    void plantedFlaw_bobsListIncludesAlicesInvoices() throws Exception {
        long id = createAsAlice();
        mvc.perform(get("/invoices").with(httpBasic("bob", "bob-password")))
                .andExpect(jsonPath("$[*].id", hasItem((int) id)));
    }

    @Test
    void plantedFlaw_bobCanDeleteAlicesInvoice() throws Exception {
        long id = createAsAlice();
        mvc.perform(delete("/invoices/{id}", id).with(httpBasic("bob", "bob-password")))
                .andExpect(status().isNoContent());
        mvc.perform(get("/safe/invoices/{id}", id).with(httpBasic("alice", "alice-password")))
                .andExpect(status().isNotFound());
    }

    @Test
    void bobCannotUpdateAlicesInvoice() throws Exception {
        long id = createAsAlice();
        mvc.perform(put("/invoices/{id}", id).with(httpBasic("bob", "bob-password"))
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isNotFound());
    }

    @Test
    void safeEndpointsAreOwnerOnly() throws Exception {
        long id = createAsAlice();
        mvc.perform(get("/safe/invoices/{id}", id).with(httpBasic("bob", "bob-password")))
                .andExpect(status().isNotFound());
        mvc.perform(get("/safe/invoices").with(httpBasic("bob", "bob-password")))
                .andExpect(jsonPath("$[*].id", not(hasItem((int) id))));
        mvc.perform(delete("/safe/invoices/{id}", id).with(httpBasic("bob", "bob-password")))
                .andExpect(status().isNotFound());
        mvc.perform(get("/safe/invoices/{id}", id).with(httpBasic("alice", "alice-password")))
                .andExpect(status().isOk());
    }

    @Test
    void anonymousRequestsAreRejected() throws Exception {
        long id = createAsAlice();
        mvc.perform(get("/invoices/{id}", id)).andExpect(status().isUnauthorized());
    }

    @Test
    void jwtLoginWorksAndBadPasswordIsRejected() throws Exception {
        String login = mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\": \"alice\", \"password\": \"alice-password\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String token = JsonPath.read(login, "$.token");

        long id = createAsAlice();
        mvc.perform(get("/safe/invoices/{id}", id).header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\": \"alice\", \"password\": \"wrong\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void openApiSpecIsPublic() throws Exception {
        mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
    }
}
