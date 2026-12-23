package bolascanner.app;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;
import java.security.Principal;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Invoice API. Endpoints under /invoices contain the planted flaws; the /safe/invoices twins are the
 * correct versions, so the scanner can show it tells the two apart.
 *
 * <p>Planted flaws (turned off with {@code --demo.planted-flaw.enabled=false}):
 * <ul>
 *   <li>GET /invoices lists every user's invoices</li>
 *   <li>GET /invoices/{id} has no ownership check</li>
 *   <li>DELETE /invoices/{id} has no ownership check</li>
 * </ul>
 * PUT /invoices/{id} is deliberately correct, so not every endpoint on a vulnerable path is vulnerable.
 */
@RestController
public class InvoiceController {

    /** No owner field: a client can't assign an invoice to someone else. */
    public record InvoiceRequest(
            @NotNull @Positive BigDecimal amount,
            @NotBlank @Size(max = 255) String description) {
    }

    public record InvoiceResponse(Long id, String owner, BigDecimal amount, String description) {
        static InvoiceResponse from(Invoice invoice) {
            return new InvoiceResponse(
                    invoice.getId(), invoice.getOwner(), invoice.getAmount(), invoice.getDescription());
        }
    }

    private final InvoiceRepository invoices;
    private final boolean flawed;

    public InvoiceController(
            InvoiceRepository invoices,
            @Value("${demo.planted-flaw.enabled:true}") boolean plantedFlawEnabled) {
        this.invoices = invoices;
        this.flawed = plantedFlawEnabled;
    }

    @PostMapping("/invoices")
    @ResponseStatus(HttpStatus.CREATED)
    public InvoiceResponse create(@Valid @RequestBody InvoiceRequest request, Principal principal) {
        // The owner always comes from the authenticated user, never from the request body.
        Invoice saved = invoices.save(new Invoice(principal.getName(), request.amount(), request.description()));
        return InvoiceResponse.from(saved);
    }

    // ---------------------------------------------------------------- planted flaws

    /** PLANTED FLAW: returns everyone's invoices, not just the caller's. */
    @GetMapping("/invoices")
    public List<InvoiceResponse> list(Principal principal) {
        List<Invoice> result = flawed ? invoices.findAll() : invoices.findByOwnerOrderById(principal.getName());
        return result.stream().map(InvoiceResponse::from).toList();
    }

    /** PLANTED FLAW (BOLA / IDOR): any logged-in user can read any invoice by its ID. */
    @GetMapping("/invoices/{id}")
    public InvoiceResponse get(@PathVariable Long id, Principal principal) {
        Invoice invoice = flawed ? invoices.findById(id).orElseThrow(InvoiceController::notFound) : owned(id, principal);
        return InvoiceResponse.from(invoice);
    }

    /** Correct: only the owner can update. */
    @PutMapping("/invoices/{id}")
    @Transactional
    public InvoiceResponse update(@PathVariable Long id, @Valid @RequestBody InvoiceRequest request,
            Principal principal) {
        Invoice invoice = owned(id, principal);
        invoice.update(request.amount(), request.description());
        return InvoiceResponse.from(invoice);
    }

    /** PLANTED FLAW: any logged-in user can delete any invoice. */
    @DeleteMapping("/invoices/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable Long id, Principal principal) {
        Invoice invoice = flawed ? invoices.findById(id).orElseThrow(InvoiceController::notFound) : owned(id, principal);
        invoices.delete(invoice);
    }

    // ---------------------------------------------------------------- safe twins

    @GetMapping("/safe/invoices")
    public List<InvoiceResponse> listSafe(Principal principal) {
        return invoices.findByOwnerOrderById(principal.getName()).stream().map(InvoiceResponse::from).toList();
    }

    /** Returns 404 (not 403) for other users' invoices so it doesn't reveal that the ID exists. */
    @GetMapping("/safe/invoices/{id}")
    public InvoiceResponse getSafe(@PathVariable Long id, Principal principal) {
        return InvoiceResponse.from(owned(id, principal));
    }

    @PutMapping("/safe/invoices/{id}")
    @Transactional
    public InvoiceResponse updateSafe(@PathVariable Long id, @Valid @RequestBody InvoiceRequest request,
            Principal principal) {
        return update(id, request, principal);
    }

    @DeleteMapping("/safe/invoices/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteSafe(@PathVariable Long id, Principal principal) {
        invoices.delete(owned(id, principal));
    }

    // ----------------------------------------------------------------

    private Invoice owned(Long id, Principal principal) {
        return invoices.findByIdAndOwner(id, principal.getName()).orElseThrow(InvoiceController::notFound);
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
}
