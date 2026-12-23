package bolascanner.app;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Nested resources: /projects/{projectId}/notes/{noteId}.
 *
 * <p>PLANTED FLAW: GET on a single note checks that the note belongs to the project in the URL, but
 * not that the caller owns that project. A common real-world mistake: the check looks like an
 * authorization check but only validates the URL. PATCH on the same path is correct.
 */
@RestController
public class ProjectController {

    public record ProjectRequest(@NotBlank @Size(max = 100) String name) {
    }

    public record ProjectResponse(Long id, String owner, String name) {
        static ProjectResponse from(Project p) {
            return new ProjectResponse(p.getId(), p.getOwner(), p.getName());
        }
    }

    public record NoteRequest(@NotBlank @Size(max = 1000) String text) {
    }

    public record NoteResponse(Long id, Long projectId, String text) {
        static NoteResponse from(Note n) {
            return new NoteResponse(n.getId(), n.getProject().getId(), n.getText());
        }
    }

    private final ProjectRepository projects;
    private final NoteRepository notes;
    private final boolean flawed;

    public ProjectController(ProjectRepository projects, NoteRepository notes,
            @Value("${demo.planted-flaw.enabled:true}") boolean plantedFlawEnabled) {
        this.projects = projects;
        this.notes = notes;
        this.flawed = plantedFlawEnabled;
    }

    @PostMapping("/projects")
    @ResponseStatus(HttpStatus.CREATED)
    public ProjectResponse create(@Valid @RequestBody ProjectRequest request, Principal principal) {
        return ProjectResponse.from(projects.save(new Project(principal.getName(), request.name())));
    }

    @GetMapping("/projects/{projectId}")
    public ProjectResponse get(@PathVariable Long projectId, Principal principal) {
        return ProjectResponse.from(ownedProject(projectId, principal));
    }

    @PostMapping("/projects/{projectId}/notes")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public NoteResponse createNote(@PathVariable Long projectId, @Valid @RequestBody NoteRequest request,
            Principal principal) {
        Project project = ownedProject(projectId, principal);
        return NoteResponse.from(notes.save(new Note(project, request.text())));
    }

    @GetMapping("/projects/{projectId}/notes")
    @Transactional(readOnly = true)
    public List<NoteResponse> listNotes(@PathVariable Long projectId, Principal principal) {
        ownedProject(projectId, principal);
        return notes.findByProjectIdOrderById(projectId).stream().map(NoteResponse::from).toList();
    }

    /** PLANTED FLAW: validates the note is in the project, never that the caller owns the project. */
    @GetMapping("/projects/{projectId}/notes/{noteId}")
    @Transactional(readOnly = true)
    public NoteResponse getNote(@PathVariable Long projectId, @PathVariable Long noteId, Principal principal) {
        if (!flawed) {
            ownedProject(projectId, principal);
        }
        return NoteResponse.from(notes.findByIdAndProjectId(noteId, projectId).orElseThrow(ProjectController::notFound));
    }

    /** Correct: checks project ownership first. */
    @PatchMapping("/projects/{projectId}/notes/{noteId}")
    @Transactional
    public NoteResponse updateNote(@PathVariable Long projectId, @PathVariable Long noteId,
            @Valid @RequestBody NoteRequest request, Principal principal) {
        ownedProject(projectId, principal);
        Note note = notes.findByIdAndProjectId(noteId, projectId).orElseThrow(ProjectController::notFound);
        note.setText(request.text());
        return NoteResponse.from(note);
    }

    private Project ownedProject(Long projectId, Principal principal) {
        return projects.findByIdAndOwner(projectId, principal.getName()).orElseThrow(ProjectController::notFound);
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
}
