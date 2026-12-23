package bolascanner.app;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface InvoiceRepository extends JpaRepository<Invoice, Long> {

    Optional<Invoice> findByIdAndOwner(Long id, String owner);

    List<Invoice> findByOwnerOrderById(String owner);
}
