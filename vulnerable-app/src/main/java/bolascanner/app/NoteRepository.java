package bolascanner.app;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface NoteRepository extends JpaRepository<Note, Long> {

    Optional<Note> findByIdAndProjectId(Long id, Long projectId);

    List<Note> findByProjectIdOrderById(Long projectId);
}
