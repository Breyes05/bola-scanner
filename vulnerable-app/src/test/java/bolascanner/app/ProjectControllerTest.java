package bolascanner.app;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class ProjectControllerTest {

    @Autowired
    MockMvc mvc;

    private long postAsAlice(String path, String json) throws Exception {
        String body = mvc.perform(post(path).with(httpBasic("alice", "alice-password"))
                        .contentType(MediaType.APPLICATION_JSON).content(json))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.id")).longValue();
    }

    @Test
    void plantedFlaw_bobCanReadNoteInAlicesProject_butNotThePatchOrProject() throws Exception {
        long projectId = postAsAlice("/projects", "{\"name\": \"alice's project\"}");
        long noteId = postAsAlice("/projects/" + projectId + "/notes", "{\"text\": \"secret\"}");

        mvc.perform(get("/projects/{p}/notes/{n}", projectId, noteId).with(httpBasic("bob", "bob-password")))
                .andExpect(status().isOk());

        mvc.perform(patch("/projects/{p}/notes/{n}", projectId, noteId).with(httpBasic("bob", "bob-password"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"text\": \"hacked\"}"))
                .andExpect(status().isNotFound());
        mvc.perform(get("/projects/{p}", projectId).with(httpBasic("bob", "bob-password")))
                .andExpect(status().isNotFound());
        mvc.perform(get("/projects/{p}/notes", projectId).with(httpBasic("bob", "bob-password")))
                .andExpect(status().isNotFound());
    }
}
