package com.xcreate.usersystem.api.admin;

import java.net.URI;
import java.util.List;

import com.xcreate.usersystem.client.ClientService;
import com.xcreate.usersystem.user.UserPrincipal;

import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 管理端：OAuth 应用（client）管理 /api/v1/admin/clients。 */
@RestController
@RequestMapping("/api/v1/admin/clients")
@Validated
public class ClientAdminController {

	public record StatusRequest(boolean enabled) {

	}

	private final ClientService clientService;

	public ClientAdminController(ClientService clientService) {
		this.clientService = clientService;
	}

	@GetMapping
	public List<ClientService.ClientView> list() {
		return clientService.list();
	}

	@GetMapping("/{clientId}")
	public ClientService.ClientView get(@PathVariable String clientId) {
		return clientService.get(clientId);
	}

	@PostMapping
	public ResponseEntity<ClientService.CreatedClient> create(@Valid @RequestBody ClientService.CreateRequest body,
			@AuthenticationPrincipal UserPrincipal actor) {
		ClientService.CreatedClient created = clientService.create(body,
				actor == null ? null : actor.getUsername());
		return ResponseEntity.status(HttpStatus.CREATED)
			.location(URI.create("/api/v1/admin/clients/" + created.view().clientId()))
			.body(created);
	}

	@PutMapping("/{clientId}")
	public ClientService.ClientView update(@PathVariable String clientId,
			@RequestBody ClientService.UpdateRequest body, @AuthenticationPrincipal UserPrincipal actor) {
		return clientService.update(clientId, body, actor == null ? null : actor.getUsername());
	}

	@PutMapping("/{clientId}/status")
	public ResponseEntity<Void> setStatus(@PathVariable String clientId, @RequestBody StatusRequest body,
			@AuthenticationPrincipal UserPrincipal actor) {
		clientService.setStatus(actor == null ? null : actor.getUsername(), clientId, body.enabled());
		return ResponseEntity.noContent().build();
	}

	/** 重置客户端密钥：非幂等，返回的新密钥仅此一次。 */
	@PostMapping("/{clientId}/secrets")
	public ResponseEntity<java.util.Map<String, String>> resetSecret(@PathVariable String clientId,
			@AuthenticationPrincipal UserPrincipal actor) {
		String secret = clientService.resetSecret(clientId, actor == null ? null : actor.getUsername());
		return ResponseEntity.status(HttpStatus.CREATED).body(java.util.Map.of("clientSecret", secret));
	}

	@DeleteMapping("/{clientId}")
	public ResponseEntity<Void> delete(@PathVariable String clientId,
			@AuthenticationPrincipal UserPrincipal actor) {
		clientService.delete(clientId, actor == null ? null : actor.getUsername());
		return ResponseEntity.noContent().build();
	}

}
